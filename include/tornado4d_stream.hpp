// ============================================================================
// tornado4d_stream.hpp — Incremental (streaming) Tornado-4D-TAE
// ============================================================================
// Bounded-memory AEAD for arbitrarily large inputs. The context buffers only
// a single 64-byte partial block and an 8-word running checksum per stream.
//
// Seal:
//   stream::SealCtx c;
//   stream::seal_init(c, ek, nonce);
//   stream::seal_aad(c, ad, ad_len);                   // optional binding data
//   size_t n = stream::seal_update(c, in, len, out);   // n <= len
//   ... repeat ...
//   uint8_t tail[64], tag[32];
//   size_t t = stream::seal_final(c, tail, sizeof(tail), tag);
//
// Open (mirror image; open_final verifies the tag and returns bool).
// ============================================================================
#pragma once

#include "tornado4d.hpp"
#include "tornado4d_avx2.hpp"

#include <cstddef>
#include <cstdint>
#include <cstring>

namespace tornado4d::v5::stream {

// ---------------------------------------------------------------------------
// Shared checksum / AD / tag helpers
// ---------------------------------------------------------------------------
namespace detail {

// Feed AD bytes into sumA (full blocks + one ozs-padded partial).
inline void aad_absorb(uint64_t sumA[8], const ExpandedKey& ek,
                       const uint8_t nonce[16],
                       const uint8_t* ad, size_t len) {
    Tweak t;
    uint8_t tmp[64], buf[64];
    size_t off = 0;
    uint64_t idx = 0;
    while (off + 64 <= len) {
        tornado4d::v5::domain_tweak(tornado4d::v5::tae::kDomAdFull, idx++, nonce, t);
        tornado4d::v5::encrypt_block(ek, t, ad + off, tmp);
        tornado4d::v5::xor_words(sumA, tmp);
        off += 64;
    }
    const size_t rem = len - off;
    if (rem) {
        tornado4d::v5::ozs_pad(ad + off, rem, buf);
        tornado4d::v5::domain_tweak(tornado4d::v5::tae::kDomAdPart, rem, nonce, t);
        tornado4d::v5::encrypt_block(ek, t, buf, tmp);
        tornado4d::v5::xor_words(sumA, tmp);
    }
}

// Tag = E(kDomTag, (|A|mod64)|((|M|mod64)<<8))(sumM) ^ sumA  (spec §8).
inline void finalize_tag(uint64_t sumM[8], const uint64_t sumA[8],
                         const ExpandedKey& ek, const uint8_t nonce[16],
                         uint64_t aad_len, uint64_t msg_len, uint8_t tag[32]) {
    Tweak t;
    uint8_t buf[64], tmp[64];
    tornado4d::v5::domain_tweak(tornado4d::v5::tae::kDomTag,
        (uint64_t)(aad_len & 63) | ((uint64_t)(msg_len & 63) << 8), nonce, t);
    for (unsigned w = 0; w < 8; ++w)
        tornado4d::v5::store64_le(buf + 8 * w, sumM[w]);
    tornado4d::v5::encrypt_block(ek, t, buf, tmp);
    for (unsigned w = 0; w < 4; ++w)
        tornado4d::v5::store64_le(tag + 8 * w,
            tornado4d::v5::load64_le(tmp + 8 * w) ^ sumA[w]);
    tornado4d::v5::secure_zero(buf, sizeof(buf));
    tornado4d::v5::secure_zero(tmp, sizeof(tmp));
}

} // namespace detail

// ---------------------------------------------------------------------------
// Seal (encrypt) context
// ---------------------------------------------------------------------------
struct SealCtx {
    const ExpandedKey* ek = nullptr;
    uint8_t  nonce[16] = {0};
    uint64_t sumA[8] = {0,0,0,0,0,0,0,0};
    uint64_t sumM[8] = {0,0,0,0,0,0,0,0};
    uint64_t idx = 0;         // next full message block index
    uint64_t aad_len = 0;
    uint64_t msg_len = 0;     // total plaintext fed so far
    uint8_t  tail[64] = {0};  // buffered partial block (< 64 bytes)
    size_t   tail_len = 0;
};

inline void seal_init(SealCtx& c, const ExpandedKey& ek, const uint8_t nonce[16]) {
    c.ek = &ek;
    memcpy(c.nonce, nonce, 16);
    memset(c.sumA, 0, sizeof(c.sumA));
    memset(c.sumM, 0, sizeof(c.sumM));
    c.idx = 0; c.aad_len = 0; c.msg_len = 0; c.tail_len = 0;
}

inline void seal_aad(SealCtx& c, const uint8_t* ad, size_t len) {
    if (len) detail::aad_absorb(c.sumA, *c.ek, c.nonce, ad, len);
    c.aad_len += len;
}

// Encrypt `len` plaintext bytes; returns the number of ciphertext bytes
// written to `out` (may be < len while a trailing partial block is buffered).
inline size_t seal_update(SealCtx& c, const uint8_t* in, size_t len, uint8_t* out) {
    c.msg_len += len;
    size_t written = 0;
    Tweak t;

    // 1. Top up any buffered partial block.
    if (c.tail_len > 0) {
        const size_t space = 64 - c.tail_len;
        const size_t take = (space < len) ? space : len;
        memcpy(c.tail + c.tail_len, in, take);
        c.tail_len += take;
        in += take; len -= take;
        if (c.tail_len < 64) return written;   // still buffering
        tornado4d::v5::domain_tweak(tornado4d::v5::tae::kDomMsgFull, c.idx, c.nonce, t);
        for (unsigned j = 0; j < 8; ++j)
            c.sumM[j] ^= tornado4d::v5::load64_le(c.tail + 8 * j);
        tornado4d::v5::encrypt_block(*c.ek, t, c.tail, out + written);
        written += 64;
        ++c.idx;
        c.tail_len = 0;
    }

    // 2. Bulk full blocks via the AVX2-aware batch wrapper.
    const size_t nblocks = len / 64;
    if (nblocks > 0) {
        constexpr size_t kChunk = 64;   // 64 blocks = 4 KB tweak table
        uint64_t tw[kChunk][4];
        size_t done = 0;
        while (done < nblocks) {
            const size_t nb = (nblocks - done < kChunk) ? (nblocks - done) : kChunk;
            for (size_t b = 0; b < nb; ++b) {
                Tweak tt;
                tornado4d::v5::domain_tweak(tornado4d::v5::tae::kDomMsgFull,
                                            c.idx + done + b, c.nonce, tt);
                tw[b][0] = tt.w[0]; tw[b][1] = tt.w[1];
                tw[b][2] = tt.w[2]; tw[b][3] = tt.w[3];
            }
            tornado4d::v5::avx2::encrypt_blocks(*c.ek, tw,
                in + done * 64, nb, out + written);
            for (size_t b = 0; b < nb; ++b)
                for (unsigned j = 0; j < 8; ++j)
                    c.sumM[j] ^= tornado4d::v5::load64_le(in + (done + b) * 64 + 8 * j);
            written += nb * 64;
            done += nb;
        }
        c.idx += nblocks;
        in += nblocks * 64;
        len -= nblocks * 64;
    }

    // 3. Buffer the remaining tail (< 64 bytes).
    if (len > 0) {
        memcpy(c.tail, in, len);
        c.tail_len = len;
    }
    return written;
}

// Emit the final masked block ciphertext (if any) and the 32-byte tag.
inline size_t seal_final(SealCtx& c, uint8_t* out_tail, size_t out_cap,
                         uint8_t tag[32]) {
    size_t tail_out = 0;
    const size_t rem = c.tail_len;
    if (rem > 0 && out_cap >= rem) {
        Tweak t;
        uint8_t buf[64], pad[64], ozs[64];
        tornado4d::v5::domain_tweak(tornado4d::v5::tae::kDomMsgMask, c.idx, c.nonce, t);
        memset(buf, 0, 64);
        tornado4d::v5::encrypt_block(*c.ek, t, buf, pad);
        for (size_t j = 0; j < rem; ++j)
            out_tail[j] = (uint8_t)(c.tail[j] ^ pad[j]);
        tail_out = rem;
        tornado4d::v5::ozs_pad(c.tail, rem, ozs);
        tornado4d::v5::xor_words(c.sumM, ozs);
        tornado4d::v5::secure_zero(buf, sizeof(buf));
        tornado4d::v5::secure_zero(pad, sizeof(pad));
        tornado4d::v5::secure_zero(ozs, sizeof(ozs));
    }
    detail::finalize_tag(c.sumM, c.sumA, *c.ek, c.nonce, c.aad_len, c.msg_len, tag);
    return tail_out;
}

// ---------------------------------------------------------------------------
// Open (decrypt) context
// ---------------------------------------------------------------------------
struct OpenCtx {
    const ExpandedKey* ek = nullptr;
    uint8_t  nonce[16] = {0};
    uint64_t sumA[8] = {0,0,0,0,0,0,0,0};
    uint64_t sumM[8] = {0,0,0,0,0,0,0,0};
    uint64_t idx = 0;
    uint64_t aad_len = 0;
    uint64_t msg_len = 0;
    uint8_t  tail[64] = {0};
    size_t   tail_len = 0;
};

inline void open_init(OpenCtx& c, const ExpandedKey& ek, const uint8_t nonce[16]) {
    c.ek = &ek;
    memcpy(c.nonce, nonce, 16);
    memset(c.sumA, 0, sizeof(c.sumA));
    memset(c.sumM, 0, sizeof(c.sumM));
    c.idx = 0; c.aad_len = 0; c.msg_len = 0; c.tail_len = 0;
}

inline void open_aad(OpenCtx& c, const uint8_t* ad, size_t len) {
    if (len) detail::aad_absorb(c.sumA, *c.ek, c.nonce, ad, len);
    c.aad_len += len;
}

// Decrypt `len` ciphertext bytes; returns number of plaintext bytes written.
inline size_t open_update(OpenCtx& c, const uint8_t* in, size_t len, uint8_t* out) {
    c.msg_len += len;
    size_t written = 0;
    Tweak t;

    if (c.tail_len > 0) {
        const size_t space = 64 - c.tail_len;
        const size_t take = (space < len) ? space : len;
        memcpy(c.tail + c.tail_len, in, take);
        c.tail_len += take;
        in += take; len -= take;
        if (c.tail_len < 64) return written;
        tornado4d::v5::domain_tweak(tornado4d::v5::tae::kDomMsgFull, c.idx, c.nonce, t);
        tornado4d::v5::decrypt_block(*c.ek, t, c.tail, out + written);
        for (unsigned j = 0; j < 8; ++j)
            c.sumM[j] ^= tornado4d::v5::load64_le(out + written + 8 * j);
        written += 64;
        ++c.idx;
        c.tail_len = 0;
    }

    const size_t nblocks = len / 64;
    if (nblocks > 0) {
        constexpr size_t kChunk = 64;
        uint64_t tw[kChunk][4];
        size_t done = 0;
        while (done < nblocks) {
            const size_t nb = (nblocks - done < kChunk) ? (nblocks - done) : kChunk;
            for (size_t b = 0; b < nb; ++b) {
                Tweak tt;
                tornado4d::v5::domain_tweak(tornado4d::v5::tae::kDomMsgFull,
                                            c.idx + done + b, c.nonce, tt);
                tw[b][0] = tt.w[0]; tw[b][1] = tt.w[1];
                tw[b][2] = tt.w[2]; tw[b][3] = tt.w[3];
            }
            tornado4d::v5::avx2::decrypt_blocks(*c.ek, tw,
                in + done * 64, nb, out + written);
            for (size_t b = 0; b < nb; ++b)
                for (unsigned j = 0; j < 8; ++j)
                    c.sumM[j] ^= tornado4d::v5::load64_le(out + written + b * 64 + 8 * j);
            written += nb * 64;
            done += nb;
        }
        c.idx += nblocks;
        in += nblocks * 64;
        len -= nblocks * 64;
    }

    if (len > 0) {
        memcpy(c.tail, in, len);
        c.tail_len = len;
    }
    return written;
}

// Decrypt the final buffered block (if any), verify the tag, and return
// success. On failure, out_tail is zeroized and false is returned.
inline bool open_final(OpenCtx& c, uint8_t* out_tail, size_t out_cap,
                       const uint8_t tag[32]) {
    size_t tail_out = 0;
    const size_t rem = c.tail_len;
    if (rem > 0 && out_cap >= rem) {
        Tweak t;
        uint8_t buf[64], pad[64], ozs[64];
        tornado4d::v5::domain_tweak(tornado4d::v5::tae::kDomMsgMask, c.idx, c.nonce, t);
        memset(buf, 0, 64);
        tornado4d::v5::encrypt_block(*c.ek, t, buf, pad);
        for (size_t j = 0; j < rem; ++j)
            out_tail[j] = (uint8_t)(c.tail[j] ^ pad[j]);
        tail_out = rem;
        tornado4d::v5::ozs_pad(out_tail, rem, ozs);
        tornado4d::v5::xor_words(c.sumM, ozs);
        tornado4d::v5::secure_zero(buf, sizeof(buf));
        tornado4d::v5::secure_zero(pad, sizeof(pad));
        tornado4d::v5::secure_zero(ozs, sizeof(ozs));
    }

    uint8_t calc[32];
    detail::finalize_tag(c.sumM, c.sumA, *c.ek, c.nonce, c.aad_len, c.msg_len, calc);
    uint8_t diff = 0;
    for (size_t j = 0; j < 32; ++j) diff |= (uint8_t)(tag[j] ^ calc[j]);
    tornado4d::v5::secure_zero(calc, sizeof(calc));
    if (diff != 0) {
        if (out_tail) tornado4d::v5::secure_zero(out_tail, tail_out);
        return false;
    }
    (void)tail_out;
    return true;
}

} // namespace tornado4d::v5::stream
