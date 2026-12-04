// ============================================================================
// tornado4d_kdf.hpp — Memory-hard key derivation for Tornado-4D v5.0
// ============================================================================
// Zero-dependency: uses the cipher itself as the only primitive.
// Chain-with-skip memory filling + sequential chaining + salt-as-tweak.
//
// Usage:
//   uint8_t key[64];
//   uint8_t salt[16];  // random, per-user
//   tornado4d::v5::kdf::derive(
//       4096, 3,                      // 4 MB, 3 passes
//       (uint8_t*)"my password", 11,
//       salt, key);
//   tornado4d::v5::expand_key(key, ek);
//   // ... encrypt ...
// ============================================================================
#pragma once

#include "tornado4d.hpp"
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <cstdlib>

namespace tornado4d::v5::kdf {

namespace detail {

inline void xor_block64(uint8_t dst[64], const uint8_t a[64], const uint8_t b[64]) {
    for (size_t i = 0; i < 64; ++i) dst[i] = (uint8_t)(a[i] ^ b[i]);
}

inline void xor_into64(uint8_t dst[64], const uint8_t src[64]) {
    for (size_t i = 0; i < 64; ++i) dst[i] ^= src[i];
}

// Absorb arbitrary-length password + salt + params into a 512-bit master seed
// via Davies-Meyer compression over Tornado-4D, domain-separated from passes.
inline void absorb_password(const uint8_t* password, size_t pwlen,
                            uint64_t salt_lo, uint64_t salt_hi,
                            uint32_t mem_kb, uint32_t passes,
                            uint8_t seed[64]) {
    memset(seed, 0, 64);
    uint8_t block[64], out[64];
    ExpandedKey ek;

    size_t off = 0;
    uint64_t chunk_idx = 0;
    while (off + 64 <= pwlen) {
        memcpy(block, password + off, 64);
        tornado4d::v5::expand_key(block, ek);
        Tweak tw{{ 0x4B44460100000000ULL | chunk_idx,
                   (uint64_t)pwlen, salt_lo, salt_hi }};
        tornado4d::v5::encrypt_block(ek, tw, seed, out);
        xor_into64(seed, out);
        off += 64;
        ++chunk_idx;
    }

    memset(block, 0, 64);
    const size_t rem = pwlen - off;
    if (rem > 0) memcpy(block, password + off, rem);
    block[rem] = 0x80;
    tornado4d::v5::expand_key(block, ek);
    Tweak tw_fin{{ 0x4B44460200000000ULL | chunk_idx,
                   (uint64_t)pwlen,
                   salt_lo ^ ((uint64_t)mem_kb << 32) ^ (uint64_t)passes,
                   salt_hi }};
    tornado4d::v5::encrypt_block(ek, tw_fin, seed, out);
    xor_into64(seed, out);

    tornado4d::v5::secure_zero(block, sizeof(block));
    tornado4d::v5::secure_zero(out, sizeof(out));
    tornado4d::v5::secure_zero(&ek, sizeof(ek));
}

// Data-independent pseudorandom index for pass 1 (Argon2i-style).
inline size_t indep_index(uint64_t pass, uint64_t i,
                          uint64_t salt_lo, uint64_t salt_hi, size_t M) {
    uint64_t x = (pass * 0x9E3779B97F4A7C15ULL) ^ (i * 0xBF58476D1CE4E5B9ULL)
               ^ salt_lo ^ tornado4d::v5::rotl64(salt_hi, 27);
    x = (x ^ (x >> 30)) * 0xBF58476D1CE4E5B9ULL;
    x = (x ^ (x >> 27)) * 0x94D049BB133111EBULL;
    x ^= (x >> 31);
    return (size_t)(x % (uint64_t)M);
}

} // namespace detail

// Derive a 512-bit key from a password and salt using memory-hard iteration.
//
// Parameters:
//   mem_kb  — desired memory in kilobytes (e.g., 1024 = 1 MB).
//             M = floor(mem_kb * 1024 / (64 + sizeof(ExpandedKey))).
//             Typical: 1024 (light), 4096 (balanced), 16384 (strong).
//   passes  — number of sequential passes over the buffer (3 is standard).
//   password, pwlen — the password bytes.
//   salt[16] — 128-bit random salt (different per user).
//   derived_key[64] — output: 512-bit key ready for expand_key().
// Returns true on success, false on invalid parameters or allocation failure.
// On failure, derived_key is zeroed.
inline bool derive(uint32_t mem_kb, uint32_t passes,
                   const uint8_t* password, size_t pwlen,
                   const uint8_t salt[16],
                   uint8_t derived_key[64]) {
    if (!derived_key || !salt || (pwlen > 0 && !password) || passes == 0 || mem_kb == 0) {
        if (derived_key) tornado4d::v5::secure_zero(derived_key, 64);
        return false;
    }

    struct Block { uint8_t ct[64]; ExpandedKey ek; };
    const size_t block_size = sizeof(Block);
    size_t M = ((size_t)mem_kb * 1024U) / block_size;
    if (M < 16) M = 16;
    if (M > 262144) M = 262144;

    Block* buf = (Block*)malloc(M * sizeof(Block));
    if (!buf) {
        tornado4d::v5::secure_zero(derived_key, 64);
        return false;
    }

    const uint64_t salt_lo = tornado4d::v5::load64_le(salt);
    const uint64_t salt_hi = tornado4d::v5::load64_le(salt + 8);

    // ---- Absorb arbitrary-length password + salt + params ----
    uint8_t seed[64];
    detail::absorb_password(password, pwlen, salt_lo, salt_hi, mem_kb, passes, seed);

    // ---- Phase 1: Initialize buffer ----
    ExpandedKey master_ek;
    tornado4d::v5::expand_key(seed, master_ek);
    uint8_t zero[64] = {0};
    for (size_t i = 0; i < M; ++i) {
        Tweak t_init{{ 0x4B44461000000000ULL, (uint64_t)i, salt_lo, salt_hi }};
        tornado4d::v5::encrypt_block(master_ek, t_init, zero, buf[i].ct);
        tornado4d::v5::expand_key(buf[i].ct, buf[i].ek);
    }

    // ---- Phase 2: P passes of hybrid chain-with-skip ----
    // Pass 1 uses data-independent indexing (resists cache-timing side channels);
    // Passes 2..P use data-dependent indexing (resists TMTO / ASIC optimization).
    uint8_t pt[64];
    for (uint32_t pass = 1; pass <= passes; ++pass) {
        for (size_t i = 0; i < M; ++i) {
            const size_t j = (i == 0) ? M - 1 : i - 1;
            const size_t k = (pass == 1)
                ? detail::indep_index(pass, i, salt_lo, salt_hi, M)
                : (size_t)(tornado4d::v5::load64_le(buf[i].ct) % (uint64_t)M);

            detail::xor_block64(pt, buf[j].ct, buf[k].ct);

            Tweak t_pass{{ 0x4B44462000000000ULL | (uint64_t)pass,
                           (uint64_t)i, salt_lo, salt_hi }};
            tornado4d::v5::encrypt_block(buf[j].ek, t_pass, pt, buf[i].ct);
            tornado4d::v5::expand_key(buf[i].ct, buf[i].ek);
        }
    }

    // ---- Phase 3: XOR all blocks together ----
    uint8_t result[64] = {0};
    for (size_t i = 0; i < M; ++i)
        detail::xor_into64(result, buf[i].ct);

    // ---- Finalize: 10 Davies-Meyer cipher iterations ----
    ExpandedKey ek_stretch;
    uint8_t tmp[64];
    for (uint64_t r = 0; r < 10; ++r) {
        tornado4d::v5::expand_key(result, ek_stretch);
        Tweak t_stretch{{ 0x4B44463000000000ULL | r, (uint64_t)M, salt_lo, salt_hi }};
        tornado4d::v5::encrypt_block(ek_stretch, t_stretch, result, tmp);
        detail::xor_into64(result, tmp);
    }

    memcpy(derived_key, result, 64);

    // ---- Fence-protected zeroization of all secrets ----
    tornado4d::v5::secure_zero(buf, M * sizeof(Block));
    free(buf);
    tornado4d::v5::secure_zero(seed, sizeof(seed));
    tornado4d::v5::secure_zero(&master_ek, sizeof(master_ek));
    tornado4d::v5::secure_zero(pt, sizeof(pt));
    tornado4d::v5::secure_zero(result, sizeof(result));
    tornado4d::v5::secure_zero(tmp, sizeof(tmp));
    tornado4d::v5::secure_zero(&ek_stretch, sizeof(ek_stretch));
    return true;
}

// Convenience: derive with recommended defaults (4 MB, 3 passes).
inline bool derive_default(const uint8_t* password, size_t pwlen,
                           const uint8_t salt[16],
                           uint8_t derived_key[64]) {
    return derive(4096, 3, password, pwlen, salt, derived_key);
}

} // namespace tornado4d::v5::kdf