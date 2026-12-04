// ============================================================================
// tornado4d_avx512.hpp — AVX-512 (8-way) Vectorized Kernels
// ============================================================================
// STATUS: UNVERIFIED ON THIS HOST. The build machine has no AVX-512 CPU and
// its QEMU TCG lacks AVX-512 emulation, so the differential test that guards
// this file is SKIPPED here. Run `make test_avx512` on an AVX-512F+AVX512BW
// host (e.g. Skylake-Server / Ice Lake) to validate before relying on it.
//
// The kernels are a width-8 widening of the exhaustively-verified AVX2 x4
// kernels (include/tornado4d_avx2.hpp): same word-major layout (ZMM register i
// holds 64-bit word i of 8 blocks; 16-bit sub-lane j = CORDIC column j), and
// identical arithmetic. Dispatch is OPT-IN — nothing here is called by the
// default avx2::encrypt_blocks path.
//
// Requires AVX512F + AVX512BW. No-op on non-x86 or with -DT4D_NO_AVX512.
// ============================================================================
#pragma once

#include "tornado4d.hpp"

#include <cstddef>
#include <cstdint>
#include <cstring>

#if defined(__x86_64__) && !defined(T4D_NO_AVX512)
#  if defined(__GNUC__) && !defined(__clang__)
#    pragma GCC push_options
#    pragma GCC target("avx512f,avx512bw,avx512vl")
#    include <immintrin.h>
#    pragma GCC pop_options
#  else
#    include <immintrin.h>
#  endif
#endif

#if defined(__x86_64__) && !defined(T4D_NO_AVX512)
#  define T4D_AVX512_FUNC __attribute__((target("avx512f,avx512bw,avx512vl")))
#else
#  define T4D_AVX512_FUNC /* none */
#endif

namespace tornado4d::v5::avx512 {

// Packed CORDIC angles (identical values to the AVX2 kernel).
inline constexpr uint64_t kDeltaPacked[14] = {
    0x003D002B001D0011ULL, 0x007A0056003A0022ULL, 0x00B7008100570033ULL,
    0x00F400AC00740044ULL, 0x013100D700910055ULL, 0x016E010200AE0066ULL,
    0x01AB012D00CB0077ULL, 0x01E8015800E80088ULL, 0x0225018301050099ULL,
    0x026201AE012200AAULL, 0x029F01D9013F00BBULL, 0x02DC0204015C00CCULL,
    0x0319022F017900DDULL, 0x0356025A019600EEULL,
};
inline constexpr uint64_t kGammaPacked = 0x003D002B001D0011ULL;

#if defined(__x86_64__) && !defined(T4D_NO_AVX512)

// Unsigned 16-bit compare -> all-ones/all-zero vector (AVX-512 masks -> vector).
T4D_AVX512_FUNC
inline __m512i cmpgt_epu16(__m512i a, __m512i b) {
    __mmask32 m = _mm512_cmp_epu16_mask(a, b, _MM_CMPINT_GT);
    return _mm512_movm_epi16(m);
}

// 16-bit Barrett reduction mod q = 3329 (spec §7) — same as AVX2 barrett16.
T4D_AVX512_FUNC
inline __m512i barrett16(__m512i x) {
    __m512i t = _mm512_srli_epi16(
        _mm512_mulhi_epu16(x, _mm512_set1_epi16(5039)), 8);
    __m512i r0 = _mm512_sub_epi16(x,
        _mm512_mullo_epi16(t, _mm512_set1_epi16(3329)));
    __m512i r0q = _mm512_sub_epi16(r0, _mm512_set1_epi16(3329));
    return _mm512_min_epu16(r0, r0q);
}

// Lane split x -> (h vertical, u); x = q*h + u.
T4D_AVX512_FUNC
inline void split16(__m512i x, __m512i& h, __m512i& u) {
    __m512i t = _mm512_srli_epi16(
        _mm512_mulhi_epu16(x, _mm512_set1_epi16(5039)), 8);
    __m512i r0 = _mm512_sub_epi16(x,
        _mm512_mullo_epi16(t, _mm512_set1_epi16(3329)));
    __m512i ge = cmpgt_epu16(r0, _mm512_set1_epi16(3328));
    u = _mm512_sub_epi16(r0, _mm512_and_si512(ge, _mm512_set1_epi16(3329)));
    h = _mm512_add_epi16(t, _mm512_and_si512(ge, _mm512_set1_epi16(1)));
}

// (a*b) mod q in 16-bit lanes — mirrors the AVX2 mod_mul16 exactly.
T4D_AVX512_FUNC
inline __m512i mod_mul16(__m512i a, __m512i b) {
    __m512i lo = _mm512_mullo_epi16(a, b);
    __m512i hi = _mm512_mulhi_epu16(a, b);
    const __m512i k = _mm512_set1_epi16(2285);
    __m512i h0 = _mm512_mullo_epi16(hi, k);
    __m512i h1 = _mm512_mulhi_epu16(hi, k);
    __m512i t0 = _mm512_add_epi16(lo, h0);
    __m512i c1 = cmpgt_epu16(h0,
        _mm512_sub_epi16(_mm512_set1_epi16((short)0xFFFF), lo));
    c1 = _mm512_and_si512(c1, _mm512_set1_epi16(1));
    __m512i ch = _mm512_add_epi16(c1, h1);
    __m512i chk = _mm512_mullo_epi16(ch, k);
    __m512i s = _mm512_add_epi16(t0, chk);
    __m512i c2 = cmpgt_epu16(chk,
        _mm512_sub_epi16(_mm512_set1_epi16((short)0xFFFF), t0));
    c2 = _mm512_and_si512(c2, _mm512_set1_epi16(1));
    __m512i r = barrett16(s);
    r = _mm512_add_epi16(r, _mm512_mullo_epi16(c2, k));
    return barrett16(r);
}

// 64-bit rotate-left by a constant (AVX-512 vprolq — single instruction).
// Fold to a macro: clang requires the shift to be an integer constant.
#define T4D_ROTL64_512(x, n) _mm512_rol_epi64((x), (n))

// ---------------------------------------------------------------------------
// 4D CORDIC G_3329 — 8-way (mirrors avx2::cordic_g_x4)
//   X[0..3]: word-major; ZMM lane = block index (8 blocks); 16-bit sub-lane = column.
// ---------------------------------------------------------------------------
T4D_AVX512_FUNC
inline void cordic_g_x8(const __m512i X[4], unsigned r, __m512i Y[4]) {
    __m512i U[4], H[4];
    for (unsigned i = 0; i < 4; ++i) split16(X[i], H[i], U[i]);

    __m512i D = _mm512_set1_epi64((long long)kDeltaPacked[r]);
    __m512i G = _mm512_set1_epi64((long long)kGammaPacked);
    __m512i k2q = _mm512_set1_epi16((short)(2 * kQ));
    __m512i kq  = _mm512_set1_epi16((short)kQ);

    __m512i du0 = mod_mul16(D, U[0]);
    __m512i du1 = mod_mul16(D, U[1]);
    __m512i du2 = mod_mul16(D, U[2]);
    __m512i du3 = mod_mul16(D, U[3]);
    __m512i V[4];
    V[0] = barrett16(_mm512_add_epi16(_mm512_sub_epi16(U[0], du1), k2q));
    V[1] = barrett16(_mm512_add_epi16(du0, U[1]));
    V[2] = barrett16(_mm512_add_epi16(_mm512_sub_epi16(U[2], du3), k2q));
    V[3] = barrett16(_mm512_add_epi16(du2, U[3]));

    __m512i gv0 = mod_mul16(G, V[0]);
    __m512i gv1 = mod_mul16(G, V[1]);
    __m512i gv2 = mod_mul16(G, V[2]);
    __m512i gv3 = mod_mul16(G, V[3]);
    U[0] = barrett16(_mm512_add_epi16(_mm512_sub_epi16(V[0], gv2), k2q));
    U[2] = barrett16(_mm512_add_epi16(gv0, V[2]));
    U[1] = barrett16(_mm512_add_epi16(_mm512_sub_epi16(V[1], gv3), k2q));
    U[3] = barrett16(_mm512_add_epi16(gv1, V[3]));

    __m512i k19 = _mm512_set1_epi16(19);
    __m512i k2285 = _mm512_set1_epi16(2285);
    for (unsigned i = 0; i < 4; ++i) {
        unsigned hi = (i + 1) % 4;
        __m512i hs19 = _mm512_movm_epi16(_mm512_cmpeq_epi16_mask(H[hi], k19));
        __m512i upgt = cmpgt_epu16(U[i], _mm512_set1_epi16(2284));
        __m512i fold = _mm512_and_si512(hs19, upgt);
        __m512i up = _mm512_sub_epi16(U[i], _mm512_and_si512(fold, k2285));
        Y[i] = _mm512_add_epi16(up, _mm512_mullo_epi16(H[hi], kq));
    }
}

// ---------------------------------------------------------------------------
// Round function F — 8-way (mirrors avx2::feistel_f_x4)
// ---------------------------------------------------------------------------
T4D_AVX512_FUNC
inline void feistel_f_x8(const __m512i R[4], const Words4& rk,
                         const __m512i rt[4], unsigned r, __m512i F[4]) {
    __m512i W[4];
    for (unsigned i = 0; i < 4; ++i) {
        __m512i k = _mm512_set1_epi64((long long)rk.w[i]);
        W[i] = _mm512_xor_si512(_mm512_add_epi64(R[i], k), rt[i]);
    }
    W[0] = _mm512_add_epi64(W[0], W[1]); W[3] = T4D_ROTL64_512(_mm512_xor_si512(W[3], W[0]), 13);
    W[2] = _mm512_add_epi64(W[2], W[3]); W[1] = T4D_ROTL64_512(_mm512_xor_si512(W[1], W[2]), 19);
    W[0] = _mm512_add_epi64(W[0], W[1]); W[3] = T4D_ROTL64_512(_mm512_xor_si512(W[3], W[0]), 29);
    W[2] = _mm512_add_epi64(W[2], W[3]); W[1] = T4D_ROTL64_512(_mm512_xor_si512(W[1], W[2]), 37);
    W[0] = _mm512_add_epi64(W[0], W[2]); W[1] = T4D_ROTL64_512(_mm512_xor_si512(W[1], W[0]), 7);
    W[2] = _mm512_add_epi64(W[2], W[3]); W[3] = T4D_ROTL64_512(_mm512_xor_si512(W[3], W[2]), 23);
    W[0] = _mm512_add_epi64(W[0], W[3]); W[2] = T4D_ROTL64_512(_mm512_xor_si512(W[2], W[0]), 41);
    W[1] = _mm512_add_epi64(W[1], W[2]); W[3] = T4D_ROTL64_512(_mm512_xor_si512(W[3], W[1]), 53);

    __m512i Z[4];
    cordic_g_x8(W, r, Z);

    __m512i Cb = _mm512_set1_epi64((long long)kC[r % 8]);
    for (unsigned i = 0; i < 4; ++i) {
        unsigned i1 = (i + 1) % 4, i2 = (i + 2) % 4;
        F[i] = _mm512_xor_si512(
            T4D_ROTL64_512(_mm512_add_epi64(Z[i1], Cb), 17), Z[i2]);
    }
}

// ---------------------------------------------------------------------------
// encrypt_block_x8 / decrypt_block_x8 — 8 blocks with 8 independent tweaks.
// in/out: 8 consecutive 64-byte blocks (512 bytes). Mirrors avx2 x4.
// ---------------------------------------------------------------------------
T4D_AVX512_FUNC
inline void encrypt_block_x8(const ExpandedKey& ek, const Tweak t[8],
                             const uint8_t* in, uint8_t* out) {
    __m512i L[4], R[4];
    for (unsigned i = 0; i < 4; ++i) {
        L[i] = _mm512_add_epi64(
            _mm512_set_epi64(
                (long long)tornado4d::v5::load64_le(in + 7*64 + 8*i),
                (long long)tornado4d::v5::load64_le(in + 6*64 + 8*i),
                (long long)tornado4d::v5::load64_le(in + 5*64 + 8*i),
                (long long)tornado4d::v5::load64_le(in + 4*64 + 8*i),
                (long long)tornado4d::v5::load64_le(in + 3*64 + 8*i),
                (long long)tornado4d::v5::load64_le(in + 2*64 + 8*i),
                (long long)tornado4d::v5::load64_le(in + 1*64 + 8*i),
                (long long)tornado4d::v5::load64_le(in + 0*64 + 8*i)),
            _mm512_set1_epi64((long long)ek.kw_in[0].w[i]));
        R[i] = _mm512_add_epi64(
            _mm512_set_epi64(
                (long long)tornado4d::v5::load64_le(in + 7*64 + 32 + 8*i),
                (long long)tornado4d::v5::load64_le(in + 6*64 + 32 + 8*i),
                (long long)tornado4d::v5::load64_le(in + 5*64 + 32 + 8*i),
                (long long)tornado4d::v5::load64_le(in + 4*64 + 32 + 8*i),
                (long long)tornado4d::v5::load64_le(in + 3*64 + 32 + 8*i),
                (long long)tornado4d::v5::load64_le(in + 2*64 + 32 + 8*i),
                (long long)tornado4d::v5::load64_le(in + 1*64 + 32 + 8*i),
                (long long)tornado4d::v5::load64_le(in + 0*64 + 32 + 8*i)),
            _mm512_set1_epi64((long long)ek.kw_in[1].w[i]));
    }
    __m512i T5[5];
    for (unsigned k = 0; k < 4; ++k)
        T5[k] = _mm512_set_epi64(
            (long long)t[7].w[k], (long long)t[6].w[k],
            (long long)t[5].w[k], (long long)t[4].w[k],
            (long long)t[3].w[k], (long long)t[2].w[k],
            (long long)t[1].w[k], (long long)t[0].w[k]);
    T5[4] = _mm512_xor_si512(
        _mm512_xor_si512(_mm512_xor_si512(T5[0], T5[1]),
                         _mm512_xor_si512(T5[2], T5[3])),
        _mm512_set1_epi64((long long)kC[3]));

    for (unsigned r = 0; r < kRounds; ++r) {
        __m512i RT[4];
        for (unsigned k = 0; k < 4; ++k) RT[k] = T5[(r + k) % 5];
        RT[1] = _mm512_add_epi64(RT[1], _mm512_set1_epi64((long long)r));
        RT[3] = _mm512_add_epi64(RT[3], _mm512_set1_epi64((long long)kC[r % 8]));
        __m512i F[4];
        feistel_f_x8(R, ek.round_key[r], RT, r, F);
        __m512i nr[4];
        for (unsigned i = 0; i < 4; ++i) nr[i] = _mm512_xor_si512(L[i], F[i]);
        for (unsigned i = 0; i < 4; ++i) { L[i] = R[i]; R[i] = nr[i]; }
    }
    for (unsigned i = 0; i < 4; ++i) {
        uint64_t lane[8];
        __m512i w = _mm512_add_epi64(R[i],
            _mm512_set1_epi64((long long)ek.kw_out[0].w[i]));
        _mm512_storeu_si512((void*)lane, w);
        for (unsigned b = 0; b < 8; ++b)
            tornado4d::v5::store64_le(out + b*64 + 8*i, lane[b]);
        w = _mm512_add_epi64(L[i],
            _mm512_set1_epi64((long long)ek.kw_out[1].w[i]));
        _mm512_storeu_si512((void*)lane, w);
        for (unsigned b = 0; b < 8; ++b)
            tornado4d::v5::store64_le(out + b*64 + 32 + 8*i, lane[b]);
    }
}

T4D_AVX512_FUNC
inline void decrypt_block_x8(const ExpandedKey& ek, const Tweak t[8],
                             const uint8_t* in, uint8_t* out) {
    __m512i L[4], R[4];
    for (unsigned i = 0; i < 4; ++i) {
        R[i] = _mm512_sub_epi64(
            _mm512_set_epi64(
                (long long)tornado4d::v5::load64_le(in + 7*64 + 8*i),
                (long long)tornado4d::v5::load64_le(in + 6*64 + 8*i),
                (long long)tornado4d::v5::load64_le(in + 5*64 + 8*i),
                (long long)tornado4d::v5::load64_le(in + 4*64 + 8*i),
                (long long)tornado4d::v5::load64_le(in + 3*64 + 8*i),
                (long long)tornado4d::v5::load64_le(in + 2*64 + 8*i),
                (long long)tornado4d::v5::load64_le(in + 1*64 + 8*i),
                (long long)tornado4d::v5::load64_le(in + 0*64 + 8*i)),
            _mm512_set1_epi64((long long)ek.kw_out[0].w[i]));
        L[i] = _mm512_sub_epi64(
            _mm512_set_epi64(
                (long long)tornado4d::v5::load64_le(in + 7*64 + 32 + 8*i),
                (long long)tornado4d::v5::load64_le(in + 6*64 + 32 + 8*i),
                (long long)tornado4d::v5::load64_le(in + 5*64 + 32 + 8*i),
                (long long)tornado4d::v5::load64_le(in + 4*64 + 32 + 8*i),
                (long long)tornado4d::v5::load64_le(in + 3*64 + 32 + 8*i),
                (long long)tornado4d::v5::load64_le(in + 2*64 + 32 + 8*i),
                (long long)tornado4d::v5::load64_le(in + 1*64 + 32 + 8*i),
                (long long)tornado4d::v5::load64_le(in + 0*64 + 32 + 8*i)),
            _mm512_set1_epi64((long long)ek.kw_out[1].w[i]));
    }
    __m512i T5[5];
    for (unsigned k = 0; k < 4; ++k)
        T5[k] = _mm512_set_epi64(
            (long long)t[7].w[k], (long long)t[6].w[k],
            (long long)t[5].w[k], (long long)t[4].w[k],
            (long long)t[3].w[k], (long long)t[2].w[k],
            (long long)t[1].w[k], (long long)t[0].w[k]);
    T5[4] = _mm512_xor_si512(
        _mm512_xor_si512(_mm512_xor_si512(T5[0], T5[1]),
                         _mm512_xor_si512(T5[2], T5[3])),
        _mm512_set1_epi64((long long)kC[3]));

    for (int r = (int)kRounds - 1; r >= 0; --r) {
        unsigned ur = (unsigned)r;
        __m512i RT[4];
        for (unsigned k = 0; k < 4; ++k) RT[k] = T5[(ur + k) % 5];
        RT[1] = _mm512_add_epi64(RT[1], _mm512_set1_epi64((long long)ur));
        RT[3] = _mm512_add_epi64(RT[3], _mm512_set1_epi64((long long)kC[ur % 8]));
        __m512i F[4];
        feistel_f_x8(L, ek.round_key[ur], RT, ur, F);
        __m512i pl[4];
        for (unsigned i = 0; i < 4; ++i) pl[i] = _mm512_xor_si512(R[i], F[i]);
        for (unsigned i = 0; i < 4; ++i) { R[i] = L[i]; L[i] = pl[i]; }
    }
    for (unsigned i = 0; i < 4; ++i) {
        uint64_t lane[8];
        __m512i w = _mm512_sub_epi64(L[i],
            _mm512_set1_epi64((long long)ek.kw_in[0].w[i]));
        _mm512_storeu_si512((void*)lane, w);
        for (unsigned b = 0; b < 8; ++b)
            tornado4d::v5::store64_le(out + b*64 + 8*i, lane[b]);
        w = _mm512_sub_epi64(R[i],
            _mm512_set1_epi64((long long)ek.kw_in[1].w[i]));
        _mm512_storeu_si512((void*)lane, w);
        for (unsigned b = 0; b < 8; ++b)
            tornado4d::v5::store64_le(out + b*64 + 32 + 8*i, lane[b]);
    }
}

#endif  // __x86_64__ && !T4D_NO_AVX512

// ---------------------------------------------------------------------------
// Runtime detection + opt-in 8-way batch wrappers (scalar tail).
// Not wired into the default dispatch — call these explicitly after checking
// cpu_supports_avx512(), or rely on the guarded test suite.
// ---------------------------------------------------------------------------
inline bool cpu_supports_avx512() {
#if defined(__x86_64__) && !defined(T4D_NO_AVX512)
    return __builtin_cpu_supports("avx512f") && __builtin_cpu_supports("avx512bw");
#else
    return false;
#endif
}

inline void encrypt_blocks(const ExpandedKey& ek, const uint64_t tweaks[][4],
                           const uint8_t* in, size_t n_blocks, uint8_t* out) {
#if defined(__x86_64__) && !defined(T4D_NO_AVX512)
    if (cpu_supports_avx512()) {
        const size_t n8 = n_blocks & ~(size_t)7;
        for (size_t i = 0; i < n8; i += 8) {
            Tweak t8[8];
            for (unsigned b = 0; b < 8; ++b) {
                t8[b].w[0] = tweaks[i + b][0]; t8[b].w[1] = tweaks[i + b][1];
                t8[b].w[2] = tweaks[i + b][2]; t8[b].w[3] = tweaks[i + b][3];
            }
            encrypt_block_x8(ek, t8, in + i * 64, out + i * 64);
        }
        for (size_t i = n8; i < n_blocks; ++i) {
            Tweak t;
            t.w[0] = tweaks[i][0]; t.w[1] = tweaks[i][1];
            t.w[2] = tweaks[i][2]; t.w[3] = tweaks[i][3];
            tornado4d::v5::encrypt_block(ek, t, in + i * 64, out + i * 64);
        }
        return;
    }
#endif
    for (size_t i = 0; i < n_blocks; ++i) {
        Tweak t;
        t.w[0] = tweaks[i][0]; t.w[1] = tweaks[i][1];
        t.w[2] = tweaks[i][2]; t.w[3] = tweaks[i][3];
        tornado4d::v5::encrypt_block(ek, t, in + i * 64, out + i * 64);
    }
}

inline void decrypt_blocks(const ExpandedKey& ek, const uint64_t tweaks[][4],
                           const uint8_t* in, size_t n_blocks, uint8_t* out) {
#if defined(__x86_64__) && !defined(T4D_NO_AVX512)
    if (cpu_supports_avx512()) {
        const size_t n8 = n_blocks & ~(size_t)7;
        for (size_t i = 0; i < n8; i += 8) {
            Tweak t8[8];
            for (unsigned b = 0; b < 8; ++b) {
                t8[b].w[0] = tweaks[i + b][0]; t8[b].w[1] = tweaks[i + b][1];
                t8[b].w[2] = tweaks[i + b][2]; t8[b].w[3] = tweaks[i + b][3];
            }
            decrypt_block_x8(ek, t8, in + i * 64, out + i * 64);
        }
        for (size_t i = n8; i < n_blocks; ++i) {
            Tweak t;
            t.w[0] = tweaks[i][0]; t.w[1] = tweaks[i][1];
            t.w[2] = tweaks[i][2]; t.w[3] = tweaks[i][3];
            tornado4d::v5::decrypt_block(ek, t, in + i * 64, out + i * 64);
        }
        return;
    }
#endif
    for (size_t i = 0; i < n_blocks; ++i) {
        Tweak t;
        t.w[0] = tweaks[i][0]; t.w[1] = tweaks[i][1];
        t.w[2] = tweaks[i][2]; t.w[3] = tweaks[i][3];
        tornado4d::v5::decrypt_block(ek, t, in + i * 64, out + i * 64);
    }
}

// ---------------------------------------------------------------------------
// Differential self-test vs the scalar reference. Returns the number of
// mismatches over `trials` random 8-block batches, or 0 when AVX-512 is
// unavailable (the test suite reports SKIP in that case).
// ---------------------------------------------------------------------------
inline long count_mismatches(unsigned trials) {
#if defined(__x86_64__) && !defined(T4D_NO_AVX512)
    if (!cpu_supports_avx512()) return 0;
    uint64_t s = 0xA5A5A5A5DEADBEEFULL;
    auto nxt = [&]() {
        s += 0x9E3779B97F4A7C15ULL;
        uint64_t z = s;
        z = (z ^ (z >> 30)) * 0xBF58476D1CE4E5B9ULL;
        z = (z ^ (z >> 27)) * 0x94D049BB133111EBULL;
        return z ^ (z >> 31);
    };
    long m = 0;
    for (unsigned tr = 0; tr < trials; ++tr) {
        uint8_t key[64];
        for (auto& b : key) b = (uint8_t)nxt();
        ExpandedKey ek; expand_key(key, ek);
        uint8_t pt[512], ct8[512], ct1[512], back[512];
        Tweak t8[8];
        for (unsigned b = 0; b < 8; ++b) {
            for (int j = 0; j < 64; ++j) pt[b * 64 + j] = (uint8_t)nxt();
            t8[b].w[0] = nxt(); t8[b].w[1] = nxt();
            t8[b].w[2] = nxt(); t8[b].w[3] = nxt();
        }
        encrypt_block_x8(ek, t8, pt, ct8);
        for (unsigned b = 0; b < 8; ++b)
            tornado4d::v5::encrypt_block(ek, t8[b], pt + b * 64, ct1 + b * 64);
        if (memcmp(ct8, ct1, 512) != 0) ++m;
        decrypt_block_x8(ek, t8, ct8, back);
        if (memcmp(back, pt, 512) != 0) ++m;
    }
    return m;
#else
    (void)trials;
    return 0;
#endif
}

} // namespace tornado4d::v5::avx512

#undef T4D_AVX512_FUNC
#undef T4D_ROTL64_512

