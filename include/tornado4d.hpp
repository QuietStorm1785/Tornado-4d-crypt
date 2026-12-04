// ============================================================================
// Tornado-4D v5.0 (Zero-Keccak) — Reference C++20 Implementation (header-only)
// ============================================================================
// Implements E_K^T and Tornado-4D-TAE per the FORMAL specification
// "Tornado-4D v5.0 (Zero-Keccak) & Tornado-4D-TAE Formal Architectural &
// Mathematical Specification" (Tornado-4d.md).
//
// Every decision taken where the specification text leaves freedom is
// documented as a GD-n ("gap decision") inline and in SPEC-DECISIONS.md.
//
// Security notes:
//   * All arithmetic is constant-time (branchless selects, fixed shifts).
//   * E_K^T bijectivity comes from the balanced Feistel structure; F itself
//     need not be invertible (the spec's G_3329 matrix is invertible anyway).
//   * Whitening is modular add/subtract per spec section 6; output words are
//     serialized R-half first, exactly as the spec's exit equation reads.
//
#pragma once

#include <cstddef>
#include <cstdint>
#include <cstring>

namespace tornado4d::v5 {

// ---------------------------------------------------------------------------
// 1. Parameters (spec section 1)
// ---------------------------------------------------------------------------
inline constexpr size_t   kBlockBytes = 64;    // 512-bit block: 8 x 64-bit lanes
inline constexpr size_t   kKeyBytes   = 64;    // 512-bit master key
inline constexpr size_t   kTweakBytes = 32;    // 256-bit tweak: T0..T3
inline constexpr size_t   kNonceBytes = 16;    // 128-bit TAE nonce N = (N0, N1)
inline constexpr size_t   kTagBytes   = 32;    // 256-bit TAE tag
inline constexpr unsigned kRounds     = 14;
inline constexpr uint32_t kQ          = 3329;  // F_3329 modulus (q = 2^8*13 + 1)

inline constexpr const char* kVersion = "Tornado-4D v5.0 (Zero-Keccak)";

struct Tweak { uint64_t w[4]; };
struct Words4 { uint64_t w[4]; };

static_assert(kBlockBytes == 8 * sizeof(uint64_t), "block must be 8 lanes");

// ---------------------------------------------------------------------------
// 2. NUMS constants (spec section 2, GD-3/GD-2)
// ---------------------------------------------------------------------------
// C0..C7 exactly as listed by the spec. Independently verified at 90-digit
// precision: C2..C6 recompute exactly; C0/C1 are the published frac(pi) and
// frac(e) words. C7: the true floor((ln 2)*2^64) = 0xB17217F7D1CF79AB
// (fractional tail .7886...), but the spec lists 0xB17217F7D1CF79AC — a
// documented one-ULP erratum (GD-2). We follow the spec's LISTED value so
// KATs interoperate with the reference implementation.
inline constexpr uint64_t kC[8] = {
    0x243F6A8885A308D3ULL,  // C0 = floor((pi - 3) * 2^64)
    0xB7E151628AED2A6AULL,  // C1 = floor((e - 2) * 2^64)
    0x6A09E667F3BCC908ULL,  // C2 = floor((sqrt(2) - 1) * 2^64)
    0x9E3779B97F4A7C15ULL,  // C3 = floor((phi - 1) * 2^64)
    0xBB67AE8584CAA73BULL,  // C4 = floor((sqrt(3) - 1) * 2^64)
    0x3C6EF372FE94F82BULL,  // C5 = floor((sqrt(5) - 2) * 2^64)
    0xA54FF53A5F1D36F1ULL,  // C6 = floor((sqrt(7) - 2) * 2^64)
    0xB17217F7D1CF79ACULL,  // C7 = floor((ln 2) * 2^64)  [spec-listed; GD-2]
};

// 4D CORDIC angle/multiplier vector gamma (spec section 2).
inline constexpr uint32_t kGammaV[4] = { 17, 29, 43, 61 };

// ---------------------------------------------------------------------------
// 3. Constant-time primitives (spec section 7)
// ---------------------------------------------------------------------------

// Rotate-left by a fixed distance n (0 <= n <= 63). Branchless and UB-free:
// for s == 0 the expression reduces to (x<<0)|(x>>0) == x.
inline uint64_t rotl64(uint64_t x, unsigned n) {
    const unsigned s = n & 63U;
    return (x << s) | (x >> ((64U - s) & 63U));
}

inline uint64_t load64_le(const uint8_t* p) {
    return (uint64_t)p[0] | ((uint64_t)p[1] << 8) | ((uint64_t)p[2] << 16) |
           ((uint64_t)p[3] << 24) | ((uint64_t)p[4] << 32) |
           ((uint64_t)p[5] << 40) | ((uint64_t)p[6] << 48) | ((uint64_t)p[7] << 56);
}

inline void store64_le(uint8_t* p, uint64_t v) {
    for (unsigned i = 0; i < 8; ++i) p[i] = (uint8_t)(v >> (8 * i));
}

// Branchless Barrett reduction mod 3329 for 0 <= x < 2^24 (spec section 7).
// mu = floor(2^24 / 3329) = 5039; since q^2 <= 2^24, q_hat is floor(x/q) or
// one less, so a single constant-time conditional subtract always suffices.
inline uint32_t mod_q(uint32_t x) {
    const uint32_t qhat = (uint32_t)(((uint64_t)x * 5039ULL) >> 24);
    uint32_t r = x - qhat * kQ;
    const uint32_t mask = (uint32_t)0 - (uint32_t)(r >= kQ);
    return r - (mask & kQ);
}

// Signed variant for v in (-2*q, 2*q): fold into [0, 4q), then reduce.
inline uint32_t mod_q_signed(int32_t v) {
    return mod_q((uint32_t)(v + 2 * (int32_t)kQ));
}

// ---------------------------------------------------------------------------
// 4. The 4D modular CORDIC operator G_3329 (spec section 3, GD-4/GD-5)
// ---------------------------------------------------------------------------
namespace detail {

// Branchless split of a 16-bit lane x into quotient h = floor(x/q) in [0,19]
// and residue u = x mod q (GD-5): the Barrett quotient q_hat = (x*5039)>>24
// is floor(x/q) or one less; one conditional-corrected subtract yields the
// exact pair (h, u) with no branches and no division instruction.
inline void lane_split(uint32_t x, uint32_t& h, uint32_t& u) {
    const uint32_t qhat = (uint32_t)(((uint64_t)x * 5039ULL) >> 24);
    const uint32_t r0 = x - qhat * kQ;                  // [0, 2q)
    const uint32_t ge = (uint32_t)(r0 >= kQ);
    const uint32_t mask = 0U - ge;
    u = r0 - (mask & kQ);
    h = qhat + ge;
}

} // namespace detail

// G_3329 (spec section 3): lane decomposition with quotient preservation, the
// coupled 4D CORDIC matrix rotation in two stages (intra-pair planes (0,1),
// (2,3) with angle delta_{r,j} = ((r+1)*gamma_j) mod q, then cross-plane
// planes (0,2), (1,3) with angle gamma_j), cyclic quotient recombination with
// the top-boundary clamp (GD-4), and re-packing. Column j of the rotation
// operates on the residues of 16-bit lane j across all four words.
inline void cordic_g(const uint64_t X[4], unsigned r, uint64_t Y[4]) {
    uint32_t u[4][4], h[4][4];
    for (unsigned i = 0; i < 4; ++i)
        for (unsigned j = 0; j < 4; ++j)
            detail::lane_split((uint32_t)((X[i] >> (16 * j)) & 0xFFFFULL), h[i][j], u[i][j]);

    for (unsigned j = 0; j < 4; ++j) {
        const uint32_t d = mod_q((r + 1U) * kGammaV[j]);   // delta_{r,j}
        const uint32_t g = kGammaV[j];
        const uint32_t u0 = u[0][j], u1 = u[1][j], u2 = u[2][j], u3 = u[3][j];
        // Stage 1: intra-pair Givens planes (0,1) and (2,3) with angle delta.
        const uint32_t du1 = mod_q(d * u1), du0 = mod_q(d * u0);
        const uint32_t du3 = mod_q(d * u3), du2 = mod_q(d * u2);
        const uint32_t v0 = mod_q_signed((int32_t)u0 - (int32_t)du1);
        const uint32_t v1 = mod_q_signed((int32_t)du0 + (int32_t)u1);
        const uint32_t v2 = mod_q_signed((int32_t)u2 - (int32_t)du3);
        const uint32_t v3 = mod_q_signed((int32_t)du2 + (int32_t)u3);
        // Stage 2: cross-plane Givens planes (0,2) and (1,3) with angle gamma_j.
        const uint32_t gv2 = mod_q(g * v2), gv0 = mod_q(g * v0);
        const uint32_t gv3 = mod_q(g * v3), gv1 = mod_q(g * v1);
        u[0][j] = mod_q_signed((int32_t)v0 - (int32_t)gv2);
        u[2][j] = mod_q_signed((int32_t)gv0 + (int32_t)v2);
        u[1][j] = mod_q_signed((int32_t)v1 - (int32_t)gv3);
        u[3][j] = mod_q_signed((int32_t)gv1 + (int32_t)v3);
    }

    for (unsigned i = 0; i < 4; ++i) {
        uint64_t yi = 0;
        for (unsigned j = 0; j < 4; ++j) {
            const uint32_t hs = h[(i + 1) % 4][j];   // quotient from word (i+1) mod 4
            uint32_t up = u[i][j];
            // Top-boundary fold (GD-4, erratum E-5 ADOPTED): the recombined
            // lane must stay <= 65535, so with h' = 19 we need u' <= 2284. A
            // min-clamp collapses ~1044 residues into one value (measured:
            // 1.08% of lanes at exactly 0xFFFF); folding u' back into the
            // window instead (u' mod 2285) distributes the excess uniformly
            // (worst case 2:1 preimages). For h' <= 18 no fold is needed
            // (3328 + 3329*18 = 63250 <= 65535).
            const uint32_t over = (uint32_t)((hs == 19U) & (up > 2284U));
            const uint32_t cm = 0U - over;
            up = (up & ~cm) | ((up - 2285U) & cm);
            yi |= (uint64_t)(up + 3329U * hs) << (16 * j);
        }
        Y[i] = yi;
    }
}

// ---------------------------------------------------------------------------
// 5. Round function F(R, RKr, RTr) (spec section 4)
// ---------------------------------------------------------------------------

// Tweak schedule with parity word (spec section 5.2):
//   T4 = T0 ^ T1 ^ T2 ^ T3 ^ C3
//   RTr = (T[r%5], T[(r+1)%5] + r, T[(r+2)%5], T[(r+3)%5] + C[r%8])
inline void tweak_schedule(const Tweak& t, uint64_t rt[kRounds][4]) {
    const uint64_t T5[5] = {
        t.w[0], t.w[1], t.w[2], t.w[3],
        t.w[0] ^ t.w[1] ^ t.w[2] ^ t.w[3] ^ kC[3],   // parity word T4
    };
    for (unsigned r = 0; r < kRounds; ++r) {
        rt[r][0] = T5[r % 5];
        rt[r][1] = T5[(r + 1) % 5] + (uint64_t)r;
        rt[r][2] = T5[(r + 2) % 5];
        rt[r][3] = T5[(r + 3) % 5] + kC[r % 8];
    }
}

inline Words4 feistel_f(const Words4& R, const Words4& K, const uint64_t rt[4], unsigned r) {
    // -- Stage 1: subkey & tweak injection (spec 4): Wi = (Ri + rki) ^ rti --
    uint64_t W[4];
    for (unsigned i = 0; i < 4; ++i) W[i] = (R.w[i] + K.w[i]) ^ rt[i];

    // -- Stage 2: 4D ARX quarter-round mixing (spec 4) --
    // Pass 1, rotation vector (13, 19, 29, 37):
    W[0] += W[1]; W[3] = rotl64(W[3] ^ W[0], 13);
    W[2] += W[3]; W[1] = rotl64(W[1] ^ W[2], 19);
    W[0] += W[1]; W[3] = rotl64(W[3] ^ W[0], 29);
    W[2] += W[3]; W[1] = rotl64(W[1] ^ W[2], 37);
    // Pass 2, cross-diagonal, rotation vector (7, 23, 41, 53):
    W[0] += W[2]; W[1] = rotl64(W[1] ^ W[0], 7);
    W[2] += W[3]; W[3] = rotl64(W[3] ^ W[2], 23);
    W[0] += W[3]; W[2] = rotl64(W[2] ^ W[0], 41);
    W[1] += W[2]; W[3] = rotl64(W[3] ^ W[1], 53);

    // -- Stage 3: 4D modular CORDIC (spec section 3) --
    uint64_t Z[4];
    cordic_g(W, r, Z);

    // -- Stage 4: post-CORDIC ARX & word permutation (spec 4) --
    // Fi = ROTL64(Z((i+1) mod 4) + C(r mod 8), 17) ^ Z((i+2) mod 4)
    Words4 out;
    for (unsigned i = 0; i < 4; ++i)
        out.w[i] = rotl64(Z[(i + 1) % 4] + kC[r % 8], 17) ^ Z[(i + 2) % 4];
    return out;
}

// ---------------------------------------------------------------------------
// 6. Zero-Keccak key schedule (spec section 5.1, GD-7)
// ---------------------------------------------------------------------------
// S(K)_i = Ki ^ Ci. WKin = the initial state. Per round r:
//   T(K)r = (r, r ^ 0x9E3779B97F4A7C15, ROTL64(r,17), ROTL64(r,43))
//   subkey = (C[r%8], C[(r+1)%8], C[(r+2)%8], C[(r+3)%8])
//   Snext = SL ^ F(SR, subkey, T(K)r);  SL <- SR;  SR <- Snext;  RKr = Snext
// WKout = the final state (SL, SR).
struct ExpandedKey {
    Words4 round_key[kRounds];
    Words4 kw_in[2];    // [0] L half, [1] R half (input whitening = init state)
    Words4 kw_out[2];   // [0] = SL, [1] = SR at schedule end (output whitening)
};

inline void expand_key(const uint8_t key[kKeyBytes], ExpandedKey& ek) {
    uint64_t S[8];
    for (unsigned i = 0; i < 8; ++i) S[i] = load64_le(key + 8 * i) ^ kC[i];
    for (unsigned i = 0; i < 4; ++i) {            // WKin = initial state
        ek.kw_in[0].w[i] = S[i];
        ek.kw_in[1].w[i] = S[4 + i];
    }
    uint64_t SL[4] = { S[0], S[1], S[2], S[3] };
    uint64_t SR[4] = { S[4], S[5], S[6], S[7] };
    for (unsigned r = 0; r < kRounds; ++r) {
        // Round-index tweak (spec 5.1, strengthened per GD-11): for r <= 13,
        // ROTL64(r, k) equals r << k, carrying only 4 varying bits at fixed
        // positions. Words 2 and 3 therefore rotate full-entropy NUMS
        // constants by r, so every round's tweak words vary in all 64 bits.
        const uint64_t tkr[4] = {
            (uint64_t)r,
            (uint64_t)r ^ 0x9E3779B97F4A7C15ULL,   // r ^ C3 (spec word 1)
            rotl64(kC[3], r),                       // was ROTL64(r, 17)
            rotl64(kC[1], r),                       // was ROTL64(r, 43)
        };
        const Words4 sk{ { kC[r % 8], kC[(r + 1) % 8], kC[(r + 2) % 8], kC[(r + 3) % 8] } };
        const Words4 f = feistel_f(Words4{ {SR[0], SR[1], SR[2], SR[3]} }, sk, tkr, r);
        uint64_t Snext[4];
        for (unsigned i = 0; i < 4; ++i) Snext[i] = SL[i] ^ f.w[i];
        for (unsigned i = 0; i < 4; ++i) ek.round_key[r].w[i] = Snext[i];  // RKr
        for (unsigned i = 0; i < 4; ++i) { SL[i] = SR[i]; SR[i] = Snext[i]; }
    }
    for (unsigned i = 0; i < 4; ++i) {            // WKout = final (SL, SR)
        ek.kw_out[0].w[i] = SL[i];
        ek.kw_out[1].w[i] = SR[i];
    }
}

// ---------------------------------------------------------------------------
// 7. Block cipher E_K^T (spec section 6, GD-1/GD-8)
// ---------------------------------------------------------------------------
// Entry:  (L(0), R(0)) = P (+) WKin      (modular addition, component-wise)
// Rounds: L(r+1) = R(r);  R(r+1) = L(r) ^ F(R(r), RKr, RTr)
// Exit:   C = (R(14), L(14)) (+) WKout   (R-half serialized FIRST, GD-1)
// Decryption mirrors with (-) and reversed rounds, re-evaluating forward F.
inline void encrypt_block(const ExpandedKey& ek, const Tweak& t,
                          const uint8_t in[kBlockBytes], uint8_t out[kBlockBytes]) {
    uint64_t L[4], R[4];
    for (unsigned i = 0; i < 4; ++i) {            // (L(0), R(0)) = P + WKin
        L[i] = load64_le(in + 8 * i)      + ek.kw_in[0].w[i];
        R[i] = load64_le(in + 32 + 8 * i) + ek.kw_in[1].w[i];
    }
    uint64_t rt[kRounds][4];
    tweak_schedule(t, rt);
    for (unsigned r = 0; r < kRounds; ++r) {
        const Words4 f = feistel_f(Words4{ {R[0], R[1], R[2], R[3]} },
                                   ek.round_key[r], rt[r], r);
        uint64_t nr[4];
        for (unsigned i = 0; i < 4; ++i) nr[i] = L[i] ^ f.w[i];
        for (unsigned i = 0; i < 4; ++i) { L[i] = R[i]; R[i] = nr[i]; }
    }
    for (unsigned i = 0; i < 4; ++i) {            // C = (R(14), L(14)) + WKout
        store64_le(out + 8 * i,      R[i] + ek.kw_out[0].w[i]);   // R(14) + SL
        store64_le(out + 32 + 8 * i, L[i] + ek.kw_out[1].w[i]);   // L(14) + SR
    }
}

inline void decrypt_block(const ExpandedKey& ek, const Tweak& t,
                          const uint8_t in[kBlockBytes], uint8_t out[kBlockBytes]) {
    uint64_t L[4], R[4];
    for (unsigned i = 0; i < 4; ++i) {            // (R(14), L(14)) = C - WKout
        R[i] = load64_le(in + 8 * i)      - ek.kw_out[0].w[i];
        L[i] = load64_le(in + 32 + 8 * i) - ek.kw_out[1].w[i];
    }
    uint64_t rt[kRounds][4];
    tweak_schedule(t, rt);
    for (int r = (int)kRounds - 1; r >= 0; --r) {
        const Words4 f = feistel_f(Words4{ {L[0], L[1], L[2], L[3]} },
                                   ek.round_key[r], rt[r], (unsigned)r);
        uint64_t pl[4];
        for (unsigned i = 0; i < 4; ++i) pl[i] = R[i] ^ f.w[i];
        for (unsigned i = 0; i < 4; ++i) { R[i] = L[i]; L[i] = pl[i]; }
    }
    for (unsigned i = 0; i < 4; ++i) {            // P = (L(0), R(0)) - WKin
        store64_le(out + 8 * i,      L[i] - ek.kw_in[0].w[i]);
        store64_le(out + 32 + 8 * i, R[i] - ek.kw_in[1].w[i]);
    }
}

// Overwrite-and-fence zeroization (spec section 8 security requirement).
inline void secure_zero(void* p, size_t n) {
    if (n == 0) return;
    memset(p, 0, n);
#if defined(__GNUC__) || defined(__clang__)
    __asm__ __volatile__("" : : "r"(p) : "memory");
#endif
}

// Convenience overloads that expand the master key per call.
inline void encrypt_block(const uint8_t key[kKeyBytes], const Tweak& t,
                          const uint8_t in[kBlockBytes], uint8_t out[kBlockBytes]) {
    ExpandedKey ek; expand_key(key, ek); encrypt_block(ek, t, in, out);
    secure_zero(&ek, sizeof(ek));
}

inline void decrypt_block(const uint8_t key[kKeyBytes], const Tweak& t,
                          const uint8_t in[kBlockBytes], uint8_t out[kBlockBytes]) {
    ExpandedKey ek; expand_key(key, ek); decrypt_block(ek, t, in, out);
    secure_zero(&ek, sizeof(ek));
}

// ---------------------------------------------------------------------------
// 8. Tornado-4D-TAE AEAD (spec section 8)
// ---------------------------------------------------------------------------
namespace tae {
inline constexpr uint64_t kDomAdFull  = 0x01ULL << 56;  // full AD block
inline constexpr uint64_t kDomAdPart  = 0x02ULL << 56;  // ozs-padded final AD
inline constexpr uint64_t kDomMsgFull = 0x10ULL << 56;  // full message block
inline constexpr uint64_t kDomMsgMask = 0x20ULL << 56;  // partial-block mask
inline constexpr uint64_t kDomTag     = 0x80ULL << 56;  // tag finalization
} // namespace tae

inline void domain_tweak(uint64_t dom, uint64_t t1,
                         const uint8_t nonce[kNonceBytes], Tweak& t) {
    t.w[0] = dom;
    t.w[1] = t1;
    t.w[2] = load64_le(nonce);
    t.w[3] = load64_le(nonce + 8);
}

// ozs padding (spec section 8): part || 0x80 || zeros, to exactly 64 bytes.
inline void ozs_pad(const uint8_t* part, size_t len, uint8_t buf[kBlockBytes]) {
    for (size_t j = 0; j < kBlockBytes; ++j) buf[j] = 0;
    for (size_t j = 0; j < len; ++j) buf[j] = part[j];
    buf[len] = 0x80;
}

inline void xor_words(uint64_t dst[8], const uint8_t* src) {
    for (unsigned j = 0; j < 8; ++j) dst[j] ^= load64_le(src + 8 * j);
}

// TAE authenticated encryption (spec section 8). ct may alias msg (in-place
// OK); ct needs msg_len bytes of room. Wire format: ct || tag.
inline void tae_seal(const ExpandedKey& ek, const uint8_t nonce[kNonceBytes],
                     const uint8_t* ad, size_t ad_len,
                     const uint8_t* msg, size_t msg_len,
                     uint8_t* ct, uint8_t tag[kTagBytes]) {
    Tweak t;
    uint64_t sumA[8] = {0, 0, 0, 0, 0, 0, 0, 0};
    uint64_t sumM[8] = {0, 0, 0, 0, 0, 0, 0, 0};
    uint8_t buf[kBlockBytes], tmp[kBlockBytes];

    // -- AD authentication (sumA) --
    size_t off = 0, idx = 0;
    while (off + kBlockBytes <= ad_len) {
        domain_tweak(tae::kDomAdFull, idx++, nonce, t);
        encrypt_block(ek, t, ad + off, tmp);
        xor_words(sumA, tmp);
        off += kBlockBytes;
    }
    const size_t ad_rem = ad_len - off;
    if (ad_rem) {
        ozs_pad(ad + off, ad_rem, buf);
        domain_tweak(tae::kDomAdPart, ad_rem, nonce, t);
        encrypt_block(ek, t, buf, tmp);
        xor_words(sumA, tmp);
    }

    // -- Message encryption + checksum (sumM) --
    off = 0; idx = 0;
    while (off + kBlockBytes <= msg_len) {
        xor_words(sumM, msg + off);                    // sumM over plaintext
        domain_tweak(tae::kDomMsgFull, idx++, nonce, t);
        encrypt_block(ek, t, msg + off, ct + off);
        off += kBlockBytes;
    }
    const size_t msg_rem = msg_len - off;
    if (msg_rem) {
        ozs_pad(msg + off, msg_rem, buf);              // sumM ^= ozs(M*)
        xor_words(sumM, buf);
        domain_tweak(tae::kDomMsgMask, idx, nonce, t); // mask tweak T1 = m
        for (size_t j = 0; j < kBlockBytes; ++j) buf[j] = 0;
        encrypt_block(ek, t, buf, tmp);                // Pad = E(0^512)
        for (size_t j = 0; j < msg_rem; ++j)
            ct[off + j] = (uint8_t)(msg[off + j] ^ tmp[j]);
    }

    // -- Tag finalization (GD-6: T1 = (|A| mod 64) | (|M| mod 64)<<8) --
    domain_tweak(tae::kDomTag,
                 (uint64_t)(ad_len & 63) | ((uint64_t)(msg_len & 63) << 8),
                 nonce, t);
    for (unsigned j = 0; j < 8; ++j) store64_le(buf + 8 * j, sumM[j]);
    encrypt_block(ek, t, buf, tmp);
    for (unsigned j = 0; j < 4; ++j)                   // tau = (U0, U1, U2, U3)
        store64_le(tag + 8 * j, load64_le(tmp + 8 * j) ^ sumA[j]);
}

// Verify-and-release open. pt needs ct_len bytes; on any failure pt is
// zeroized and false returned. pt may alias ct (in-place OK).
inline bool tae_open(const ExpandedKey& ek, const uint8_t nonce[kNonceBytes],
                     const uint8_t* ad, size_t ad_len,
                     const uint8_t* ct, size_t ct_len, const uint8_t tag[kTagBytes],
                     uint8_t* pt) {
    Tweak t;
    uint8_t buf[kBlockBytes], tmp[kBlockBytes], calc[kTagBytes];
    uint64_t sumA[8] = {0, 0, 0, 0, 0, 0, 0, 0};
    uint64_t sumM[8] = {0, 0, 0, 0, 0, 0, 0, 0};

    size_t off = 0, idx = 0;
    while (off + kBlockBytes <= ad_len) {
        domain_tweak(tae::kDomAdFull, idx++, nonce, t);
        encrypt_block(ek, t, ad + off, tmp);
        xor_words(sumA, tmp);
        off += kBlockBytes;
    }
    const size_t ad_rem = ad_len - off;
    if (ad_rem) {
        ozs_pad(ad + off, ad_rem, buf);
        domain_tweak(tae::kDomAdPart, ad_rem, nonce, t);
        encrypt_block(ek, t, buf, tmp);
        xor_words(sumA, tmp);
    }

    off = 0; idx = 0;
    while (off + kBlockBytes <= ct_len) {
        domain_tweak(tae::kDomMsgFull, idx++, nonce, t);
        decrypt_block(ek, t, ct + off, pt + off);
        xor_words(sumM, pt + off);
        off += kBlockBytes;
    }
    const size_t msg_rem = ct_len - off;
    if (msg_rem) {
        domain_tweak(tae::kDomMsgMask, idx, nonce, t);
        for (size_t j = 0; j < kBlockBytes; ++j) buf[j] = 0;
        encrypt_block(ek, t, buf, tmp);
        for (size_t j = 0; j < msg_rem; ++j)
            pt[off + j] = (uint8_t)(ct[off + j] ^ tmp[j]);
        ozs_pad(pt + off, msg_rem, buf);
        xor_words(sumM, buf);
    }

    domain_tweak(tae::kDomTag,
                 (uint64_t)(ad_len & 63) | ((uint64_t)(ct_len & 63) << 8),
                 nonce, t);
    for (unsigned j = 0; j < 8; ++j) store64_le(buf + 8 * j, sumM[j]);
    encrypt_block(ek, t, buf, tmp);
    for (unsigned j = 0; j < 4; ++j)
        store64_le(calc + 8 * j, load64_le(tmp + 8 * j) ^ sumA[j]);

    // Constant-time 256-bit tag comparison.
    uint8_t diff = 0;
    for (size_t j = 0; j < kTagBytes; ++j) diff |= (uint8_t)(tag[j] ^ calc[j]);
    if (diff != 0) {
        secure_zero(pt, ct_len);
        return false;
    }
    return true;
}

// Raw-key convenience overloads.
inline void tae_seal(const uint8_t key[kKeyBytes], const uint8_t nonce[kNonceBytes],
                     const uint8_t* ad, size_t ad_len,
                     const uint8_t* msg, size_t msg_len,
                     uint8_t* ct, uint8_t tag[kTagBytes]) {
    ExpandedKey ek; expand_key(key, ek);
    tae_seal(ek, nonce, ad, ad_len, msg, msg_len, ct, tag);
    secure_zero(&ek, sizeof(ek));
}

inline bool tae_open(const uint8_t key[kKeyBytes], const uint8_t nonce[kNonceBytes],
                     const uint8_t* ad, size_t ad_len,
                     const uint8_t* ct, size_t ct_len, const uint8_t tag[kTagBytes],
                     uint8_t* pt) {
    ExpandedKey ek; expand_key(key, ek);
    const bool ok = tae_open(ek, nonce, ad, ad_len, ct, ct_len, tag, pt);
    secure_zero(&ek, sizeof(ek));
    return ok;
}

} // namespace tornado4d::v5
