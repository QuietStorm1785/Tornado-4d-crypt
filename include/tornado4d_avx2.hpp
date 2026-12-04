// ============================================================================
// Tornado-4D v5.0 — AVX2 (4-way) Vectorized Kernels (header-only)
// ============================================================================
// Compile without -mavx2 on the command line: the #pragma target scoping
// inside this file enables AVX2 intrinsics only within the marked regions.
// The batch API (encrypt_blocks, decrypr_blocks, tae_seal, tae_open) does
// runtime dispatch via __builtin_cpu_supports("avx2") and falls back to
// the scalar reference for non-AVX2 hosts or for block counts not divisible
// by 4.
//
// #if !defined(__x86_64__)  ...  #endif  — entire file is a no-op on ARM etc.
// ============================================================================
// ============================================================================
// Tornado-4D v5.0 — AVX2 (4-way) Vectorized Kernels (header-only)
// ============================================================================
// This file uses a per-function __attribute__((target("avx2"))) pattern so
// the host TU does NOT need -mavx2 on the command line — GCC and clang both
// compile the annotated functions with AVX2 instructions regardless of the
// TU's baseline arch.  The #pragma GCC push_options/pop_options preamble
// below is a GCC-only workaround to make the intrinsics in immintrin.h
// available to the compiler (clang's immintrin.h is unguarded).
//
// Non-x86_64 builds: the entire file compiles to a no-op (all functions are
// stubbed).
// ============================================================================
#pragma once

#include "tornado4d.hpp"

#include <cstddef>
#include <cstdint>
#include <cstring>

// ---- Intrinsic declarations (GCC needs a target hint before include) -----
#if defined(__x86_64__) && !defined(T4D_NO_AVX2)
#  if defined(__GNUC__) && !defined(__clang__)
     // GCC: intrinsics are guarded by #ifdef __AVX2__.  Force them visible.
#    pragma GCC push_options
#    pragma GCC target("avx2")
#    include <immintrin.h>
#    pragma GCC pop_options
#  else
     // Clang & others: immintrin.h is not guarded.
#    include <immintrin.h>
#  endif
#endif

// ---- Helper macro for per-function AVX2 target annotation -----------------
#if defined(__x86_64__) && !defined(T4D_NO_AVX2)
#  define AVX2_FUNC __attribute__((target("avx2")))
#else
#  define AVX2_FUNC /* none */
#endif

// ---- Packed-angle constants for the 4D CORDIC ----------------------------
// Each entry packs (δ_{r,0}, δ_{r,1}, δ_{r,2}, δ_{r,3}) into a 64-bit
// constant, where δ_{r,j} = ((r+1) * γ_j) mod 3329.
// γ = {17, 29, 43, 61} from spec section 2.
// Packed as 16-bit little-endian: bit 0-15 = δ_{r,0}, 16-31 = δ_{r,1}, etc.
// When broadcast via _mm256_set1_epi64x, sub-lane j of each 64-bit word
// gets δ_{r,j} — exactly matching CORDIC column j.
//
// Computed by /tmp/_check_deltas.cpp:
inline constexpr uint64_t kDeltaPacked[14] = {
    /* r=0: { 17, 29, 43, 61} */ 0x003D002B001D0011ULL,
    /* r=1: { 34, 58, 86,122} */ 0x007A0056003A0022ULL,
    /* r=2: { 51, 87,129,183} */ 0x00B7008100570033ULL,
    /* r=3: { 68,116,172,244} */ 0x00F400AC00740044ULL,
    /* r=4: { 85,145,215,305} */ 0x013100D700910055ULL,
    /* r=5: {102,174,258,366} */ 0x016E010200AE0066ULL,
    /* r=6: {119,203,301,427} */ 0x01AB012D00CB0077ULL,
    /* r=7: {136,232,344,488} */ 0x01E8015800E80088ULL,
    /* r=8: {153,261,387,549} */ 0x0225018301050099ULL,
    /* r=9: {170,290,430,610} */ 0x026201AE012200AAULL,
    /* r=10:{187,319,473,671} */ 0x029F01D9013F00BBULL,
    /* r=11:{204,348,516,732} */ 0x02DC0204015C00CCULL,
    /* r=12:{221,377,559,793} */ 0x0319022F017900DDULL,
    /* r=13:{238,406,602,854} */ 0x0356025A019600EEULL,
};
inline constexpr uint64_t kGammaPacked =
    0x003D002B001D0011ULL;  // 61, 43, 29, 17 — packed γ_0..γ_3, one per lane

// ---------------------------------------------------------------------------
// API namespace
// ---------------------------------------------------------------------------
namespace tornado4d::v5::avx2 {

// ---------------------------------------------------------------------------
// 1. Unsigned 16-bit comparison helpers (AVX2 lacks native unsigned 16-bit
//    compare; xor the sign bit and use the signed compare.)
// ---------------------------------------------------------------------------
#if defined(__x86_64__) && !defined(T4D_NO_AVX2)

AVX2_FUNC
inline __m256i cmpgt_epu16(__m256i a, __m256i b) {
    __m256i flip = _mm256_set1_epi16((short)0x8000);
    return _mm256_cmpgt_epi16(_mm256_xor_si256(a, flip),
                              _mm256_xor_si256(b, flip));
}

// ---------------------------------------------------------------------------
// 2. 16-bit Barrett reduction for q = 3329  (spec §7 equation)
// ---------------------------------------------------------------------------

// Branchless mod-q reduction for a vector of 16-bit unsigned lanes.
// x must be < 65536 for all lanes.
// Returns r = x mod 3329  in [0, 3328].
AVX2_FUNC
inline __m256i barrett16(__m256i x) {
    // t = floor(x * 5039 / 2^24) = floor(x/3329) or one less.
    // vpmulhuw(x, 5039) = floor(x*5039 / 2^16)
    // >> 8  gives floor(x*5039 / 2^24)
    __m256i t = _mm256_srli_epi16(
        _mm256_mulhi_epu16(x, _mm256_set1_epi16(5039)), 8);
    // r0 = x - t * q   (componentwise 16-bit sub, no borrow)
    __m256i r0 = _mm256_sub_epi16(x,
        _mm256_mullo_epi16(t, _mm256_set1_epi16(3329)));
    // r = min(r0, r0 - q)  — the subtract wraps mod 2^16 when r0 < q,
    // min selects the true residue.  Equivalent to the spec's
    // r = min(r0, (r0 - 3329) mod 2^16).
    __m256i r0_minus_q = _mm256_sub_epi16(r0, _mm256_set1_epi16(3329));
    return _mm256_min_epu16(r0, r0_minus_q);
}

// ---------------------------------------------------------------------------
// 3. Lane-split: x -> (h, u)  where x = q*h + u, 0 <= u < q, 0 <= h <= 19.
// ---------------------------------------------------------------------------
AVX2_FUNC
inline void split16(__m256i x, __m256i& h, __m256i& u) {
    __m256i t = _mm256_srli_epi16(
        _mm256_mulhi_epu16(x, _mm256_set1_epi16(5039)), 8);
    __m256i r0 = _mm256_sub_epi16(x,
        _mm256_mullo_epi16(t, _mm256_set1_epi16(3329)));
    // ge is 0xFFFF (true) or 0 (false) per lane — already a mask.
    __m256i ge = cmpgt_epu16(r0, _mm256_set1_epi16(3328)); // r0 >= 3329 ?
    u = _mm256_sub_epi16(r0,
        _mm256_and_si256(ge, _mm256_set1_epi16(3329)));
    h = _mm256_add_epi16(t,
        _mm256_and_si256(ge, _mm256_set1_epi16(1)));
}
// ---------------------------------------------------------------------------
// 4. Modular multiplication mod q  (for CORDIC Givens rotations).
//    Computes (a * b) mod q entirely in 16-bit lanes.
//    Strategy: decompose a*b into (lo, hi) halves; use the identity
//    65536 ≡ 2285 (mod q) to collapse the high half; the resulting
//    sum stays < 2 * 65536 + 5*2285, so a single barrett16 suffices
//    after handling the one possible carry.
//
//    Derivation:
//      a*b       = lo + hi * 65536         (lo = mullo, hi = mulhi)
//      a*b mod q = (lo + hi * 2285) mod q
//      hi * 2285 = h0 + h1 * 65536        (h0 = mullo(hi,2285), h1 = mulhi… ≤5)
//                ≡ h0 + h1 * 2285 (mod q)
//      a*b mod q = (lo + h0 + h1*2285) mod q
//      lo + h0 may wrap 16-bit → carry c1 (0/1)
//      lo + h0 = term_wrap + c1 * 65536
//              ≡ term_wrap + c1 * 2285  (mod q)
//      a*b mod q = (term_wrap + (c1+h1)*2285) mod q
//      (c1+h1) ≤ 6 so (c1+h1)*2285 ≤ 13710 (no further wrap)
//      term_wrap + (c1+h1)*2285 ≤ 65535 + 13710 < 2 * 65536, so at most
//      one more carry c2 (0/1).  Apply same 2285-correction.
// ---------------------------------------------------------------------------
AVX2_FUNC
inline __m256i mod_mul16(__m256i a, __m256i b) {
    // 1. Split product
    __m256i lo = _mm256_mullo_epi16(a, b);
    __m256i hi = _mm256_mulhi_epu16(a, b);
    // 2. hi * 2285
    __m256i const k2285 = _mm256_set1_epi16(2285);
    __m256i h0 = _mm256_mullo_epi16(hi, k2285);
    __m256i h1 = _mm256_mulhi_epu16(hi, k2285);  // ≤ 5
    // 3. lo + h0, with carry
    __m256i t0 = _mm256_add_epi16(lo, h0);
    __m256i c1 = cmpgt_epu16(h0,
                  _mm256_sub_epi16(_mm256_set1_epi16((short)0xFFFF), lo));
    c1 = _mm256_and_si256(c1, _mm256_set1_epi16(1));
    // 4. (c1 + h1) * 2285
    __m256i ch = _mm256_add_epi16(c1, h1);
    __m256i ch2285 = _mm256_mullo_epi16(ch, k2285);
    // 5. Final sum and possible second carry
    __m256i s = _mm256_add_epi16(t0, ch2285);
    __m256i c2 = cmpgt_epu16(ch2285,
                  _mm256_sub_epi16(_mm256_set1_epi16((short)0xFFFF), t0));
    c2 = _mm256_and_si256(c2, _mm256_set1_epi16(1));
    // 6. Reduction
    __m256i r = barrett16(s);
    // NOTE: c2 * 2285 — use mullo (16-bit multiply), not and!
    r = _mm256_add_epi16(r, _mm256_mullo_epi16(c2, k2285));
    return barrett16(r);
}

// ---------------------------------------------------------------------------
// 5. Exhaustive equivalence test: (a*b) mod q for all a,b ∈ [0,q-1].
// ---------------------------------------------------------------------------
AVX2_FUNC
inline long count_modmul_mismatches() {
    long mismatches = 0;
    uint16_t got[16];
    __m256i idx = _mm256_set_epi16(
        (short)15, (short)14, (short)13, (short)12,
        (short)11, (short)10,  (short)9,  (short)8,
        (short)7,  (short)6,   (short)5,  (short)4,
        (short)3,  (short)2,   (short)1,  (short)0);
    for (uint32_t abase = 0; abase < 3329; ++abase) {
        __m256i avec = _mm256_set1_epi16((short)(uint16_t)abase);
        for (uint32_t bbase = 0; bbase < 3329; bbase += 16) {
            __m256i bvec = _mm256_min_epu16(
                _mm256_add_epi16(_mm256_set1_epi16((short)(uint16_t)bbase), idx),
                _mm256_set1_epi16(3328));
            __m256i r = mod_mul16(avec, bvec);
            _mm256_storeu_si256((__m256i*)got, r);
            for (unsigned i = 0; i < 16; ++i) {
                uint32_t bval = bbase + i;
                if (bval >= 3329) bval = 3328;
                uint32_t expected = tornado4d::v5::mod_q(abase * bval);
                if ((uint32_t)got[i] != expected) ++mismatches;
            }
        }
    }
    return mismatches;
}

// ---------------------------------------------------------------------------
// 4. Exhaustive Barrett equivalence  (one-pass over [0, 65535]; returns
//    number of mismatches against scalar mod_q).
// ---------------------------------------------------------------------------
AVX2_FUNC
inline long count_barrett_mismatches() {
    long mismatches = 0;
    __m256i idx = _mm256_set_epi16(
        (short)15, (short)14, (short)13, (short)12,
        (short)11, (short)10,  (short)9,  (short)8,
        (short)7,  (short)6,   (short)5,  (short)4,
        (short)3,  (short)2,   (short)1,  (short)0);
    uint16_t got[16];
    for (uint32_t base = 0; base < 65536; base += 16) {
        __m256i v = _mm256_add_epi16(
            _mm256_set1_epi16((short)(uint16_t)base), idx);
        _mm256_storeu_si256((__m256i*)got, barrett16(v));
        for (unsigned i = 0; i < 16; ++i) {
            uint32_t expected = tornado4d::v5::mod_q((uint32_t)(base + i));
            if ((uint32_t)got[i] != expected) ++mismatches;
        }
    }
    return mismatches;
}

// ---------------------------------------------------------------------------
// 6. 4D Coupled CORDIC G_3329 — vectorized x4  (spec section 3)
//    X[0..3]: word-major 64-bit words, each carrying 4×16-bit sub-lanes
//             with 4 blocks interleaved (one lane = one block).
//    r: round index 0..13
//    Y[0..3]: output (same layout).
//
//    All column operations (j=0..3) happen simultaneously because the
//    packed angle constants δ_j each occupy one 16-bit sub-lane of the
//    broadcast D/G registers.
// ---------------------------------------------------------------------------
AVX2_FUNC
inline void cordic_g_x4(const __m256i X[4], unsigned r, __m256i Y[4]) {
    // ---- Split into (h, u) ----
    __m256i U[4], H[4];
    for (unsigned i = 0; i < 4; ++i)
        split16(X[i], H[i], U[i]);

    // ---- Broadcaster constants ----
    __m256i D = _mm256_set1_epi64x((long long)kDeltaPacked[r]);
    __m256i G = _mm256_set1_epi64x((long long)kGammaPacked);
    __m256i k2q16 = _mm256_set1_epi16((short)(2 * kQ));          // 6658
    __m256i kQ16  = _mm256_set1_epi16((short)kQ);

    // ---- Stage 1: intra-pair Givens (0,1) & (2,3) with angle δ ----
    __m256i du0 = mod_mul16(D, U[0]);
    __m256i du1 = mod_mul16(D, U[1]);
    __m256i du2 = mod_mul16(D, U[2]);
    __m256i du3 = mod_mul16(D, U[3]);

    __m256i V[4];
    V[0] = barrett16(_mm256_add_epi16(_mm256_sub_epi16(U[0], du1), k2q16));
    V[1] = barrett16(_mm256_add_epi16(du0, U[1]));
    V[2] = barrett16(_mm256_add_epi16(_mm256_sub_epi16(U[2], du3), k2q16));
    V[3] = barrett16(_mm256_add_epi16(du2, U[3]));

    // ---- Stage 2: cross-plane Givens (0,2) & (1,3) with angle γ ----
    __m256i gv0 = mod_mul16(G, V[0]);
    __m256i gv1 = mod_mul16(G, V[1]);
    __m256i gv2 = mod_mul16(G, V[2]);
    __m256i gv3 = mod_mul16(G, V[3]);

    U[0] = barrett16(_mm256_add_epi16(_mm256_sub_epi16(V[0], gv2), k2q16));
    U[2] = barrett16(_mm256_add_epi16(gv0, V[2]));
    U[1] = barrett16(_mm256_add_epi16(_mm256_sub_epi16(V[1], gv3), k2q16));
    U[3] = barrett16(_mm256_add_epi16(gv1, V[3]));

    // ---- Quotient borrow, fold, and re-pack ----
    __m256i k19   = _mm256_set1_epi16(19);
    __m256i k2285 = _mm256_set1_epi16(2285);
    for (unsigned i = 0; i < 4; ++i) {
        unsigned hi = (i + 1) % 4;                 // borrowed quotient index
        // Fold: hs == 19 && up > 2284  →  up -= 2285
        __m256i hs_eq_19  = _mm256_cmpeq_epi16(H[hi], k19);
        __m256i up_gt_2284 = cmpgt_epu16(U[i], _mm256_set1_epi16(2284));
        __m256i fold = _mm256_and_si256(hs_eq_19, up_gt_2284);
        __m256i up = _mm256_sub_epi16(U[i], _mm256_and_si256(fold, k2285));
        // Recombine:  up + q * hs
        Y[i] = _mm256_add_epi16(up, _mm256_mullo_epi16(H[hi], kQ16));
    }
}

// ---------------------------------------------------------------------------
// 7. ARX helpers: 64-bit rotate-left (AVX2 lacks vprolq, use shift-pair)
// ---------------------------------------------------------------------------
AVX2_FUNC
inline __m256i rotl64_13(__m256i x) {
    return _mm256_or_si256(_mm256_slli_epi64(x, 13), _mm256_srli_epi64(x, 51));
}
AVX2_FUNC
inline __m256i rotl64_19(__m256i x) {
    return _mm256_or_si256(_mm256_slli_epi64(x, 19), _mm256_srli_epi64(x, 45));
}
AVX2_FUNC
inline __m256i rotl64_29(__m256i x) {
    return _mm256_or_si256(_mm256_slli_epi64(x, 29), _mm256_srli_epi64(x, 35));
}
AVX2_FUNC
inline __m256i rotl64_37(__m256i x) {
    return _mm256_or_si256(_mm256_slli_epi64(x, 37), _mm256_srli_epi64(x, 27));
}
AVX2_FUNC
inline __m256i rotl64_7(__m256i x) {
    return _mm256_or_si256(_mm256_slli_epi64(x, 7), _mm256_srli_epi64(x, 57));
}
AVX2_FUNC
inline __m256i rotl64_23(__m256i x) {
    return _mm256_or_si256(_mm256_slli_epi64(x, 23), _mm256_srli_epi64(x, 41));
}
AVX2_FUNC
inline __m256i rotl64_41(__m256i x) {
    return _mm256_or_si256(_mm256_slli_epi64(x, 41), _mm256_srli_epi64(x, 23));
}
AVX2_FUNC
inline __m256i rotl64_53(__m256i x) {
    return _mm256_or_si256(_mm256_slli_epi64(x, 53), _mm256_srli_epi64(x, 11));
}
AVX2_FUNC
inline __m256i rotl64_17(__m256i x) {
    return _mm256_or_si256(_mm256_slli_epi64(x, 17), _mm256_srli_epi64(x, 47));
}

// ---------------------------------------------------------------------------
// 8. Round function F x4  (spec section 4)
//    R[0..3]: right-half words (word-major, 4 blocks)
//    rk: round key (ExpandedKey.round_key[r])
//    rt[0..3]: round tweak words (one YMM per word, lane = block tweak)
//    r: round index 0..13
//    Returns F[0..3] (output of F — four 64-bit words).
// ---------------------------------------------------------------------------
AVX2_FUNC
inline void feistel_f_x4(const __m256i R[4], const Words4& rk,
                          const __m256i rt[4], unsigned r,
                          __m256i F[4]) {
    // Stage 1: subkey & tweak injection
    //   W[i] = (R[i] + rk.w[i]) ^ rt[i]
    __m256i W[4];
    for (unsigned i = 0; i < 4; ++i) {
        __m256i k_bc = _mm256_set1_epi64x((long long)rk.w[i]);
        W[i] = _mm256_xor_si256(_mm256_add_epi64(R[i], k_bc), rt[i]);
    }

    // Stage 2: 4D ARX quarter-round (spec §4)
    //   Pass 1 — rotation vector (13, 19, 29, 37)
    W[0] = _mm256_add_epi64(W[0], W[1]);
    W[3] = rotl64_13(_mm256_xor_si256(W[3], W[0]));
    W[2] = _mm256_add_epi64(W[2], W[3]);
    W[1] = rotl64_19(_mm256_xor_si256(W[1], W[2]));
    W[0] = _mm256_add_epi64(W[0], W[1]);
    W[3] = rotl64_29(_mm256_xor_si256(W[3], W[0]));
    W[2] = _mm256_add_epi64(W[2], W[3]);
    W[1] = rotl64_37(_mm256_xor_si256(W[1], W[2]));

    //   Pass 2 — cross-diagonal rotation vector (7, 23, 41, 53)
    W[0] = _mm256_add_epi64(W[0], W[2]);
    W[1] = rotl64_7(_mm256_xor_si256(W[1], W[0]));
    W[2] = _mm256_add_epi64(W[2], W[3]);
    W[3] = rotl64_23(_mm256_xor_si256(W[3], W[2]));
    W[0] = _mm256_add_epi64(W[0], W[3]);
    W[2] = rotl64_41(_mm256_xor_si256(W[2], W[0]));
    W[1] = _mm256_add_epi64(W[1], W[2]);
    W[3] = rotl64_53(_mm256_xor_si256(W[3], W[1]));

    // Stage 3: 4D modular CORDIC
    __m256i Z[4];
    cordic_g_x4(W, r, Z);

    // Stage 4: post-CORDIC ARX & word permutation
    //   F[i] = ROTL64(Z[(i+1)%4] + C[r%8], 17) ^ Z[(i+2)%4]
    __m256i C_bc = _mm256_set1_epi64x((long long)kC[r % 8]);
    for (unsigned i = 0; i < 4; ++i) {
        unsigned i1 = (i + 1) % 4;
        unsigned i2 = (i + 2) % 4;
        F[i] = _mm256_xor_si256(
            rotl64_17(_mm256_add_epi64(Z[i1], C_bc)),
            Z[i2]);
    }
}

#endif  // __x86_64__ && !T4D_NO_AVX2

// ---------------------------------------------------------------------------
// 9. encrypt_block_x4 / decrypt_block_x4  (spec §6)
//    Process 4 blocks with 4 independent tweaks.
//    in/out: each pointing to 4 consecutive 64-byte blocks (256 bytes).
// ---------------------------------------------------------------------------
#if defined(__x86_64__) && !defined(T4D_NO_AVX2)

// ── encrypt_block_x4 ──────────────────────────────────────────────

AVX2_FUNC
inline void encrypt_block_x4(const ExpandedKey& ek, const Tweak t[4],
                              const uint8_t* in, uint8_t* out) {
    // Load (L(0), R(0)) = P + WKin.
    // Memory layout: 4 consecutive blocks of 64 bytes each.
    // Block b word i = *(uint64_t*)(in + b*64 + (i<4 ? 8*i : 32+8*(i-4))).
    // YMM lane = block index (word-major: same word i across 4 blocks).
    __m256i L[4], R[4];
    for (unsigned i = 0; i < 4; ++i) {
        L[i] = _mm256_add_epi64(
            _mm256_set_epi64x(
                (long long)tornado4d::v5::load64_le(in + 3*64 + 8*i),
                (long long)tornado4d::v5::load64_le(in + 2*64 + 8*i),
                (long long)tornado4d::v5::load64_le(in + 1*64 + 8*i),
                (long long)tornado4d::v5::load64_le(in + 0*64 + 8*i)),
            _mm256_set1_epi64x((long long)ek.kw_in[0].w[i]));
        R[i] = _mm256_add_epi64(
            _mm256_set_epi64x(
                (long long)tornado4d::v5::load64_le(in + 3*64 + 32 + 8*i),
                (long long)tornado4d::v5::load64_le(in + 2*64 + 32 + 8*i),
                (long long)tornado4d::v5::load64_le(in + 1*64 + 32 + 8*i),
                (long long)tornado4d::v5::load64_le(in + 0*64 + 32 + 8*i)),
            _mm256_set1_epi64x((long long)ek.kw_in[1].w[i]));
    }

    // Precompute T5 lanes for the 4 tweaks
    __m256i T5[5];
    for (unsigned k = 0; k < 4; ++k)
        T5[k] = _mm256_set_epi64x(
            (long long)t[3].w[k], (long long)t[2].w[k],
            (long long)t[1].w[k], (long long)t[0].w[k]);
    T5[4] = _mm256_xor_si256(
        _mm256_xor_si256(_mm256_xor_si256(T5[0], T5[1]),
                         _mm256_xor_si256(T5[2], T5[3])),
        _mm256_set1_epi64x((long long)kC[3]));

    // 14 Feistel rounds
    for (unsigned r = 0; r < kRounds; ++r) {
        __m256i RT[4];
        for (unsigned k = 0; k < 4; ++k) {
            unsigned idx = (r + k) % 5;
            RT[k] = T5[idx];
        }
        RT[1] = _mm256_add_epi64(RT[1], _mm256_set1_epi64x((long long)r));
        RT[3] = _mm256_add_epi64(RT[3],
                    _mm256_set1_epi64x((long long)kC[r % 8]));

        __m256i F[4];
        feistel_f_x4(R, ek.round_key[r], RT, r, F);

        __m256i nr[4];
        for (unsigned i = 0; i < 4; ++i)
            nr[i] = _mm256_xor_si256(L[i], F[i]);
        for (unsigned i = 0; i < 4; ++i) { L[i] = R[i]; R[i] = nr[i]; }
    }

    // Output whitening & store.
    // We have R(14)[i], L(14)[i] in word-major YMM registers.
    // Write them back in block-major order (4 consecutive blocks).
    for (unsigned i = 0; i < 4; ++i) {
        uint64_t lane[4];
        __m256i w = _mm256_add_epi64(R[i],
            _mm256_set1_epi64x((long long)ek.kw_out[0].w[i]));
        _mm256_storeu_si256((__m256i*)lane, w);
        for (unsigned b = 0; b < 4; ++b)
            tornado4d::v5::store64_le(out + b*64 + 8*i, lane[b]);
        w = _mm256_add_epi64(L[i],
            _mm256_set1_epi64x((long long)ek.kw_out[1].w[i]));
        _mm256_storeu_si256((__m256i*)lane, w);
        for (unsigned b = 0; b < 4; ++b)
            tornado4d::v5::store64_le(out + b*64 + 32 + 8*i, lane[b]);
    }
}

// ── decrypt_block_x4 ──────────────────────────────────────────────

AVX2_FUNC
inline void decrypt_block_x4(const ExpandedKey& ek, const Tweak t[4],
                              const uint8_t* in, uint8_t* out) {
    // Load & undo output whitening: (R(14), L(14)) = C - WKout
    // Same memory layout as encrypt: 4 consecutive blocks of 64 bytes.
    __m256i L[4], R[4];
    for (unsigned i = 0; i < 4; ++i) {
        R[i] = _mm256_sub_epi64(
            _mm256_set_epi64x(
                (long long)tornado4d::v5::load64_le(in + 3*64 + 8*i),
                (long long)tornado4d::v5::load64_le(in + 2*64 + 8*i),
                (long long)tornado4d::v5::load64_le(in + 1*64 + 8*i),
                (long long)tornado4d::v5::load64_le(in + 0*64 + 8*i)),
            _mm256_set1_epi64x((long long)ek.kw_out[0].w[i]));
        L[i] = _mm256_sub_epi64(
            _mm256_set_epi64x(
                (long long)tornado4d::v5::load64_le(in + 3*64 + 32 + 8*i),
                (long long)tornado4d::v5::load64_le(in + 2*64 + 32 + 8*i),
                (long long)tornado4d::v5::load64_le(in + 1*64 + 32 + 8*i),
                (long long)tornado4d::v5::load64_le(in + 0*64 + 32 + 8*i)),
            _mm256_set1_epi64x((long long)ek.kw_out[1].w[i]));
    }

    // Precompute T5 lanes
    __m256i T5[5];
    for (unsigned k = 0; k < 4; ++k)
        T5[k] = _mm256_set_epi64x(
            (long long)t[3].w[k], (long long)t[2].w[k],
            (long long)t[1].w[k], (long long)t[0].w[k]);
    T5[4] = _mm256_xor_si256(
        _mm256_xor_si256(_mm256_xor_si256(T5[0], T5[1]),
                         _mm256_xor_si256(T5[2], T5[3])),
        _mm256_set1_epi64x((long long)kC[3]));

    // 14 Feistel rounds (reverse order)
    for (int r = (int)kRounds - 1; r >= 0; --r) {
        unsigned ur = (unsigned)r;
        __m256i RT[4];
        for (unsigned k = 0; k < 4; ++k) {
            unsigned idx = (ur + k) % 5;
            RT[k] = T5[idx];
        }
        RT[1] = _mm256_add_epi64(RT[1], _mm256_set1_epi64x((long long)ur));
        RT[3] = _mm256_add_epi64(RT[3],
                    _mm256_set1_epi64x((long long)kC[ur % 8]));

        __m256i F[4];
        feistel_f_x4(L, ek.round_key[ur], RT, ur, F);

        __m256i pl[4];
        for (unsigned i = 0; i < 4; ++i)
            pl[i] = _mm256_xor_si256(R[i], F[i]);
        for (unsigned i = 0; i < 4; ++i) { R[i] = L[i]; L[i] = pl[i]; }
    }

    // Undo input whitening & store (block-major output)
    for (unsigned i = 0; i < 4; ++i) {
        uint64_t lane[4];
        __m256i w = _mm256_sub_epi64(L[i],
            _mm256_set1_epi64x((long long)ek.kw_in[0].w[i]));
        _mm256_storeu_si256((__m256i*)lane, w);
        for (unsigned b = 0; b < 4; ++b)
            tornado4d::v5::store64_le(out + b*64 + 8*i, lane[b]);
        w = _mm256_sub_epi64(R[i],
            _mm256_set1_epi64x((long long)ek.kw_in[1].w[i]));
        _mm256_storeu_si256((__m256i*)lane, w);
        for (unsigned b = 0; b < 4; ++b)
            tornado4d::v5::store64_le(out + b*64 + 32 + 8*i, lane[b]);
    }
}

#endif  // __x86_64__ && !T4D_NO_AVX2

// ---------------------------------------------------------------------------
// 10. Batch encrypt_blocks / decrypt_blocks with runtime CPUID dispatch.
//     Uses x4 when AVX2 is available; otherwise scalar fallback.
// ---------------------------------------------------------------------------

inline void encrypt_blocks(const ExpandedKey& ek, const uint64_t tweaks[][4],
                            const uint8_t* in, size_t n_blocks,
                            uint8_t* out) {
#if defined(__x86_64__) && !defined(T4D_NO_AVX2)
    if (__builtin_cpu_supports("avx2")) {
        size_t n4 = n_blocks & ~(size_t)3;
        for (size_t i = 0; i < n4; i += 4) {
            Tweak t4[4];
            for (unsigned b = 0; b < 4; ++b) {
                t4[b].w[0] = tweaks[i + b][0];
                t4[b].w[1] = tweaks[i + b][1];
                t4[b].w[2] = tweaks[i + b][2];
                t4[b].w[3] = tweaks[i + b][3];
            }
            encrypt_block_x4(ek, t4, in + i * 64, out + i * 64);
        }
        for (size_t i = n4; i < n_blocks; ++i) {
            Tweak t;
            t.w[0] = tweaks[i][0]; t.w[1] = tweaks[i][1];
            t.w[2] = tweaks[i][2]; t.w[3] = tweaks[i][3];
            tornado4d::v5::encrypt_block(ek, t,
                                          in + i * 64, out + i * 64);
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
                            const uint8_t* in, size_t n_blocks,
                            uint8_t* out) {
#if defined(__x86_64__) && !defined(T4D_NO_AVX2)
    if (__builtin_cpu_supports("avx2")) {
        size_t n4 = n_blocks & ~(size_t)3;
        for (size_t i = 0; i < n4; i += 4) {
            Tweak t4[4];
            for (unsigned b = 0; b < 4; ++b) {
                t4[b].w[0] = tweaks[i + b][0];
                t4[b].w[1] = tweaks[i + b][1];
                t4[b].w[2] = tweaks[i + b][2];
                t4[b].w[3] = tweaks[i + b][3];
            }
            decrypt_block_x4(ek, t4, in + i * 64, out + i * 64);
        }
        for (size_t i = n4; i < n_blocks; ++i) {
            Tweak t;
            t.w[0] = tweaks[i][0]; t.w[1] = tweaks[i][1];
            t.w[2] = tweaks[i][2]; t.w[3] = tweaks[i][3];
            tornado4d::v5::decrypt_block(ek, t,
                                          in + i * 64, out + i * 64);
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

// ===========================================================================
// 11. Tornado-4D-TAE AEAD fast path (spec §8)
//     Processes full AD and message blocks in groups of 4 via x4.
//     OZS padding, mask block, tag finalization stay scalar.
// ===========================================================================

inline void tae_seal(const ExpandedKey& ek, const uint8_t nonce[16],
                     const uint8_t* ad, size_t ad_len,
                     const uint8_t* msg, size_t msg_len,
                     uint8_t* ct, uint8_t tag[32]) {
    Tweak t4[4];
    uint64_t sumA[8] = {0,0,0,0,0,0,0,0};
    uint64_t sumM[8] = {0,0,0,0,0,0,0,0};
    uint8_t tmp[256], buf[64];

    // ---- AD authentication ------------------------------------------------
    size_t off = 0;
    uint64_t idx = 0;
    while (off + 4 * 64 <= ad_len) {
        for (unsigned b = 0; b < 4; ++b)
            tornado4d::v5::domain_tweak(tornado4d::v5::tae::kDomAdFull,
                                         idx + b, nonce, t4[b]);
        tornado4d::v5::encrypt_block(ek, t4[0], ad + off, tmp);
        for (unsigned b = 0; b < 4; ++b)
            tornado4d::v5::xor_words(sumA, tmp + b * 64);
        off += 4 * 64;  idx += 4;
    }
    while (off + 64 <= ad_len) {
        tornado4d::v5::domain_tweak(tornado4d::v5::tae::kDomAdFull,
                                     idx++, nonce, t4[0]);
        tornado4d::v5::encrypt_block(ek, t4[0], ad + off, tmp);
        tornado4d::v5::xor_words(sumA, tmp);
        off += 64;
    }
    size_t ad_rem = ad_len - off;
    if (ad_rem) {
        tornado4d::v5::ozs_pad(ad + off, ad_rem, buf);
        tornado4d::v5::domain_tweak(tornado4d::v5::tae::kDomAdPart,
                                     ad_rem, nonce, t4[0]);
        tornado4d::v5::encrypt_block(ek, t4[0], buf, tmp);
        tornado4d::v5::xor_words(sumA, tmp);
    }

    // ---- Message encryption + checksum ------------------------------------
    off = 0;  idx = 0;
    while (off + 4 * 64 <= msg_len) {
        for (unsigned w = 0; w < 8; ++w)
            for (unsigned b = 0; b < 4; ++b)
                sumM[w] ^= tornado4d::v5::load64_le(
                    msg + (off + b * 64) + 8 * w);
        for (unsigned b = 0; b < 4; ++b)
            tornado4d::v5::domain_tweak(tornado4d::v5::tae::kDomMsgFull,
                                         idx + b, nonce, t4[b]);
        tornado4d::v5::encrypt_block(ek, t4[0], msg + off, ct + off);
        off += 4 * 64;  idx += 4;
    }
    while (off + 64 <= msg_len) {
        tornado4d::v5::xor_words(sumM, msg + off);
        tornado4d::v5::domain_tweak(tornado4d::v5::tae::kDomMsgFull,
                                     idx++, nonce, t4[0]);
        tornado4d::v5::encrypt_block(ek, t4[0], msg + off, ct + off);
        off += 64;
    }
    size_t msg_rem = msg_len - off;
    if (msg_rem) {
        tornado4d::v5::ozs_pad(msg + off, msg_rem, buf);
        tornado4d::v5::xor_words(sumM, buf);
        tornado4d::v5::domain_tweak(tornado4d::v5::tae::kDomMsgMask,
                                     idx, nonce, t4[0]);
        memset(buf, 0, 64);
        tornado4d::v5::encrypt_block(ek, t4[0], buf, tmp);
        for (size_t j = 0; j < msg_rem; ++j)
            ct[off + j] = (uint8_t)(msg[off + j] ^ tmp[j]);
    }

    // ---- Tag finalization -------------------------------------------------
    tornado4d::v5::domain_tweak(tornado4d::v5::tae::kDomTag,
        (uint64_t)(ad_len & 63) | ((uint64_t)(msg_len & 63) << 8),
        nonce, t4[0]);
    for (unsigned w = 0; w < 8; ++w)
        tornado4d::v5::store64_le(buf + 8 * w, sumM[w]);
    tornado4d::v5::encrypt_block(ek, t4[0], buf, tmp);
    for (unsigned w = 0; w < 4; ++w)
        tornado4d::v5::store64_le(tag + 8 * w,
            tornado4d::v5::load64_le(tmp + 8 * w) ^ sumA[w]);
}
inline bool tae_open(const ExpandedKey& ek, const uint8_t nonce[16],
                     const uint8_t* ad, size_t ad_len,
                     const uint8_t* ct, size_t ct_len,
                     const uint8_t tag[32], uint8_t* pt) {
    Tweak t4[4];
    uint8_t buf[64], tmp[256], calc[32];
    uint64_t sumA[8] = {0,0,0,0,0,0,0,0};
    uint64_t sumM[8] = {0,0,0,0,0,0,0,0};

    size_t off = 0;
    uint64_t idx = 0;
    while (off + 4 * 64 <= ad_len) {
        for (unsigned b = 0; b < 4; ++b)
            tornado4d::v5::domain_tweak(tornado4d::v5::tae::kDomAdFull,
                                         idx + b, nonce, t4[b]);
        tornado4d::v5::encrypt_block(ek, t4[0], ad + off, tmp);
        for (unsigned b = 0; b < 4; ++b)
            tornado4d::v5::xor_words(sumA, tmp + b * 64);
        off += 4 * 64;  idx += 4;
    }
    while (off + 64 <= ad_len) {
        tornado4d::v5::domain_tweak(tornado4d::v5::tae::kDomAdFull,
                                     idx++, nonce, t4[0]);
        tornado4d::v5::encrypt_block(ek, t4[0], ad + off, tmp);
        tornado4d::v5::xor_words(sumA, tmp);
        off += 64;
    }
    size_t ad_rem = ad_len - off;
    if (ad_rem) {
        tornado4d::v5::ozs_pad(ad + off, ad_rem, buf);
        tornado4d::v5::domain_tweak(tornado4d::v5::tae::kDomAdPart,
                                     ad_rem, nonce, t4[0]);
        tornado4d::v5::encrypt_block(ek, t4[0], buf, tmp);
        tornado4d::v5::xor_words(sumA, tmp);
    }

    off = 0;  idx = 0;
    while (off + 4 * 64 <= ct_len) {
        for (unsigned b = 0; b < 4; ++b)
            tornado4d::v5::domain_tweak(tornado4d::v5::tae::kDomMsgFull,
                                         idx + b, nonce, t4[b]);
        tornado4d::v5::decrypt_block(ek, t4[0], ct + off, pt + off);
        for (unsigned w = 0; w < 8; ++w)
            for (unsigned b = 0; b < 4; ++b)
                sumM[w] ^= tornado4d::v5::load64_le(
                    pt + (off + b * 64) + 8 * w);
        off += 4 * 64;  idx += 4;
    }
    while (off + 64 <= ct_len) {
        tornado4d::v5::domain_tweak(tornado4d::v5::tae::kDomMsgFull,
                                     idx++, nonce, t4[0]);
        tornado4d::v5::decrypt_block(ek, t4[0], ct + off, pt + off);
        tornado4d::v5::xor_words(sumM, pt + off);
        off += 64;
    }
    size_t msg_rem = ct_len - off;
    if (msg_rem) {
        tornado4d::v5::domain_tweak(tornado4d::v5::tae::kDomMsgMask,
                                     idx, nonce, t4[0]);
        memset(buf, 0, 64);
        tornado4d::v5::encrypt_block(ek, t4[0], buf, tmp);
        for (size_t j = 0; j < msg_rem; ++j)
            pt[off + j] = (uint8_t)(ct[off + j] ^ tmp[j]);
        tornado4d::v5::ozs_pad(pt + off, msg_rem, buf);
        tornado4d::v5::xor_words(sumM, buf);
    }

    tornado4d::v5::domain_tweak(tornado4d::v5::tae::kDomTag,
        (uint64_t)(ad_len & 63) | ((uint64_t)(ct_len & 63) << 8),
        nonce, t4[0]);
    for (unsigned w = 0; w < 8; ++w)
        tornado4d::v5::store64_le(buf + 8 * w, sumM[w]);
    tornado4d::v5::encrypt_block(ek, t4[0], buf, tmp);
    for (unsigned w = 0; w < 4; ++w)
        tornado4d::v5::store64_le(calc + 8 * w,
            tornado4d::v5::load64_le(tmp + 8 * w) ^ sumA[w]);
    uint8_t diff = 0;
    for (size_t j = 0; j < 32; ++j)
        diff |= (uint8_t)(tag[j] ^ calc[j]);
    if (diff != 0) {
        tornado4d::v5::secure_zero(pt, ct_len);
        return false;
    }
    return true;
}

} // namespace tornado4d::v5::avx2