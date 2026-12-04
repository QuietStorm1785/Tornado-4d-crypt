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
inline void derive(uint32_t mem_kb, uint32_t passes,
                    const uint8_t* password, size_t pwlen,
                    const uint8_t salt[16],
                    uint8_t derived_key[64]) {
    // ---- Calculate number of blocks ----
    const size_t block_size = 64 + sizeof(ExpandedKey);
    size_t M = (block_size == 0) ? 256 : (size_t)mem_kb * 1024 / block_size;
    if (M < 16) M = 16;          // minimum
    if (M > 262144) M = 262144;  // 128 MB cap

    // ---- Allocate buffer: each block = 64-byte ciphertext + ExpandedKey ----
    struct Block { uint8_t ct[64]; ExpandedKey ek; };
    Block* buf = (Block*)malloc(M * sizeof(Block));
    if (!buf) { memset(derived_key, 0, 64); return; }

    // ---- Pack password into a 64-byte key buffer ----
    uint8_t pwbuf[64] = {0};
    if (pwlen >= 64) {
        memcpy(pwbuf, password, 64);
    } else {
        memcpy(pwbuf, password, pwlen);
    }

    // ---- Load salt words ----
    uint64_t salt_lo = tornado4d::v5::load64_le(salt);
    uint64_t salt_hi = tornado4d::v5::load64_le(salt + 8);

    // ---- Phase 1: Initialize buffer ----
    // Use the password as the cipher key, block index as the tweak.
    ExpandedKey master_ek;
    tornado4d::v5::expand_key(pwbuf, master_ek);
    Tweak t_init;
    memset(&t_init, 0, sizeof(t_init));
    uint8_t zero[64] = {0};
    for (size_t i = 0; i < M; ++i) {
        t_init.w[0] = (uint64_t)i;
        t_init.w[2] = salt_lo;
        t_init.w[3] = salt_hi;
        tornado4d::v5::encrypt_block(master_ek, t_init, zero, buf[i].ct);
        tornado4d::v5::expand_key(buf[i].ct, buf[i].ek);
    }

    // ---- Phase 2: P passes of chain-with-skip ----
    uint8_t pt[64];
    Tweak t_pass;
    for (unsigned pass = 1; pass <= passes; ++pass) {
        for (size_t i = 0; i < M; ++i) {
            // Sequential chain: key comes from previous block
            size_t j = (i == 0) ? M - 1 : i - 1;

            // Random skip: index from the first 64 bits of the current block
            uint64_t skip;
            memcpy(&skip, buf[i].ct, 8);
            size_t k = (size_t)(skip % M);

            // plaintext = buffer[j] ⊕ buffer[k]
            for (unsigned w = 0; w < 8; ++w)
                ((uint64_t*)pt)[w] = ((uint64_t*)buf[j].ct)[w]
                                   ^ ((uint64_t*)buf[k].ct)[w];

            // Encrypt using the previous block's expanded key
            t_pass.w[0] = (uint64_t)pass;
            t_pass.w[1] = (uint64_t)i;
            t_pass.w[2] = salt_lo;
            t_pass.w[3] = salt_hi;
            tornado4d::v5::encrypt_block(buf[j].ek, t_pass, pt, buf[i].ct);
            tornado4d::v5::expand_key(buf[i].ct, buf[i].ek);
        }
    }

    // ---- Phase 3: XOR all blocks together ----
    uint8_t result[64] = {0};
    for (size_t i = 0; i < M; ++i) {
        for (unsigned w = 0; w < 8; ++w)
            ((uint64_t*)result)[w] ^= ((uint64_t*)buf[i].ct)[w];
    }

    // ---- Stretch: 10 more cipher iterations (foils buffer recovery) ----
    ExpandedKey ek_stretch;
    Tweak t_stretch;
    memset(&t_stretch, 0, sizeof(t_stretch));
    for (int r = 0; r < 10; ++r) {
        tornado4d::v5::expand_key(result, ek_stretch);
        t_stretch.w[0] = (uint64_t)r;
        tornado4d::v5::encrypt_block(ek_stretch, t_stretch, result, result);
    }

    memcpy(derived_key, result, 64);

    // ---- Zeroize ----
    tornado4d::v5::secure_zero(buf, M * sizeof(Block));
    free(buf);
    memset(result, 0, 64);
    memset(pwbuf, 0, 64);
}

// Convenience: derive with recommended defaults (4 MB, 3 passes).
inline void derive_default(const uint8_t* password, size_t pwlen,
                            const uint8_t salt[16],
                            uint8_t derived_key[64]) {
    derive(4096, 3, password, pwlen, salt, derived_key);
}

} // namespace tornado4d::v5::kdf