// ============================================================================
// tests/test_tornado4d.cpp — self-test suite for Tornado-4D v5.0
// ============================================================================
#include "tornado4d.hpp"
#include "kat_tornado4d_v5.hpp"

#include <cstdio>
#include <cstring>

using namespace tornado4d::v5;
namespace kat = tornado4d::v5::kat;

static int g_fail = 0;

#define CHECK(cond, msg)                                                   \
    do {                                                                   \
        if (!(cond)) {                                                     \
            printf("FAIL: %s (line %d)\n", msg, __LINE__);                  \
            ++g_fail;                                                       \
        }                                                                   \
    } while (0)

struct SplitMix64 {
    uint64_t s;
    explicit SplitMix64(uint64_t seed) : s(seed) {}
    uint64_t next() {
        s += 0x9E3779B97F4A7C15ULL;
        uint64_t z = s;
        z = (z ^ (z >> 30)) * 0xBF58476D1CE4E5B9ULL;
        z = (z ^ (z >> 27)) * 0x94D049BB133111EBULL;
        return z ^ (z >> 31);
    }
};

static unsigned hd8(const uint64_t a[8], const uint64_t b[8]) {
    unsigned d = 0;
    for (unsigned i = 0; i < 8; ++i) d += (unsigned)__builtin_popcountll(a[i] ^ b[i]);
    return d;
}

// Replays the encryption round loop, capturing the state after each round
// (words in parse order: L0..L3, R0..R3).
static void encrypt_states(const ExpandedKey& ek, const Tweak& t, const uint8_t in[64],
                           uint64_t states[14][8]) {
    uint64_t L[4], R[4];
    for (unsigned i = 0; i < 4; ++i) {
        L[i] = load64_le(in + 8 * i)      + ek.kw_in[0].w[i];
        R[i] = load64_le(in + 32 + 8 * i) + ek.kw_in[1].w[i];
    }
    uint64_t rt[14][4];
    tweak_schedule(t, rt);
    for (unsigned r = 0; r < kRounds; ++r) {
        const Words4 f = feistel_f(Words4{ {R[0], R[1], R[2], R[3]} }, ek.round_key[r], rt[r], r);
        uint64_t nr[4];
        for (unsigned i = 0; i < 4; ++i) nr[i] = L[i] ^ f.w[i];
        for (unsigned i = 0; i < 4; ++i) { L[i] = R[i]; R[i] = nr[i]; }
        for (unsigned i = 0; i < 4; ++i) { states[r][i] = L[i]; states[r][4 + i] = R[i]; }
    }
}

static void test_kat_raw() {
    for (const auto& k : kat::kRaw) {
        ExpandedKey ek;
        expand_key(k.key.data(), ek);
        Tweak t;
        for (unsigned i = 0; i < 4; ++i) t.w[i] = load64_le(k.tweak.data() + 8 * i);
        uint8_t ct[64], pt[64];
        encrypt_block(ek, t, k.pt.data(), ct);
        CHECK(memcmp(ct, k.ct.data(), 64) == 0, "KAT raw ciphertext mismatch");
        decrypt_block(ek, t, k.ct.data(), pt);
        CHECK(memcmp(pt, k.pt.data(), 64) == 0, "KAT raw decryption mismatch");
    }
}

static void test_kat_tae() {
    for (const auto& tc : kat::kTae) {
        ExpandedKey ek;
        expand_key(tc.key.data(), ek);
        uint8_t ct[192], tag[32], pt[192];
        tae_seal(ek, tc.nonce.data(), tc.ad.data(), tc.ad_len, tc.msg.data(), tc.msg_len, ct, tag);
        CHECK(memcmp(ct, tc.ct.data(), tc.msg_len) == 0, "KAT TAE ciphertext mismatch");
        CHECK(memcmp(tag, tc.tag.data(), 32) == 0, "KAT TAE tag mismatch");
        memset(pt, 0xAA, sizeof(pt));
        const bool ok = tae_open(ek, tc.nonce.data(), tc.ad.data(), tc.ad_len,
                                 tc.ct.data(), tc.msg_len, tc.tag.data(), pt);
        CHECK(ok, "KAT TAE open failed");
        CHECK(memcmp(pt, tc.msg.data(), tc.msg_len) == 0, "KAT TAE plaintext mismatch");
    }
}

static void test_bijection() {
    SplitMix64 rng(0x4244424C4F434B31ULL);
    for (unsigned n = 0; n < 128; ++n) {
        uint8_t key[64], pt[64], ct[64], back[64];
        for (unsigned j = 0; j < 64; ++j) {
            key[j] = (uint8_t)rng.next();
            pt[j] = (uint8_t)rng.next();
        }
        const Tweak t{ { rng.next(), rng.next(), rng.next(), rng.next() } };
        ExpandedKey ek;
        expand_key(key, ek);
        encrypt_block(ek, t, pt, ct);
        decrypt_block(ek, t, ct, back);
        CHECK(memcmp(back, pt, 64) == 0, "bijection failed (random)");
    }
    for (unsigned v = 0; v < 2; ++v) {
        uint8_t key[64], pt[64], ct[64], back[64];
        for (unsigned j = 0; j < 64; ++j) {
            key[j] = (uint8_t)(j ^ (v ? 0xFF : 0x00));
            pt[j] = (uint8_t)(j ^ (v ? 0x00 : 0xFF));
        }
        const Tweak t{ { v ? ~0ULL : 0ULL, v ? 0ULL : ~0ULL,
                         v ? ~0ULL : 0ULL, v ? 0ULL : ~0ULL } };
        ExpandedKey ek;
        expand_key(key, ek);
        encrypt_block(ek, t, pt, ct);
        decrypt_block(ek, t, ct, back);
        CHECK(memcmp(back, pt, 64) == 0, "bijection failed (edge tweak)");
    }
}

static void test_tae_roundtrip() {
    const size_t ad_sizes[] = {0, 1, 5, 63, 64, 65, 128};
    uint8_t key[64], nonce[16], ad[200], msg[600], ct[600], ct2[600], tag[32], tag2[32], pt[600];
    for (unsigned j = 0; j < 64; ++j) key[j] = (uint8_t)(3 * j + 9);
    for (unsigned j = 0; j < 16; ++j) nonce[j] = (uint8_t)(0xA0 + j);
    for (unsigned j = 0; j < 200; ++j) ad[j] = (uint8_t)(7 * j + 3);
    for (unsigned j = 0; j < 600; ++j) msg[j] = (uint8_t)(11 * j + 17);
    ExpandedKey ek;
    expand_key(key, ek);

    for (size_t m = 0; m <= 130; ++m) {
        for (size_t a : ad_sizes) {
            tae_seal(ek, nonce, ad, a, msg, m, ct, tag);
            tae_seal(ek, nonce, ad, a, msg, m, ct2, tag2);
            CHECK(memcmp(tag, tag2, 32) == 0, "seal tag not deterministic");
            if (m > 0) CHECK(memcmp(ct, ct2, m) == 0, "seal ct not deterministic");
            memset(pt, 0xAA, sizeof(pt));
            CHECK(tae_open(ek, nonce, ad, a, ct, m, tag, pt), "open failed on valid packet");
            if (m > 0) CHECK(memcmp(pt, msg, m) == 0, "roundtrip plaintext mismatch");
        }
    }

    SplitMix64 rng(0x524954474F4C35ULL);
    for (unsigned n = 0; n < 64; ++n) {
        const size_t m = (size_t)(rng.next() % 600);
        const size_t a = (size_t)(rng.next() % 200);
        tae_seal(ek, nonce, ad, a, msg, m, ct, tag);
        memset(pt, 0xAA, sizeof(pt));
        CHECK(tae_open(ek, nonce, ad, a, ct, m, tag, pt), "open failed on random-length packet");
        if (m > 0) CHECK(memcmp(pt, msg, m) == 0, "random-length plaintext mismatch");
    }
}

static void test_tamper() {
    uint8_t key[64], nonce[16], ad[100], msg[137], ct[137], tag[32], pt[137];
    for (unsigned j = 0; j < 64; ++j) key[j] = (uint8_t)j;
    for (unsigned j = 0; j < 16; ++j) nonce[j] = (uint8_t)(0x30 + j);
    for (unsigned j = 0; j < 100; ++j) ad[j] = (uint8_t)(7 * j + 3);
    for (unsigned j = 0; j < 137; ++j) msg[j] = (uint8_t)(11 * j + 17);
    ExpandedKey ek;
    expand_key(key, ek);
    tae_seal(ek, nonce, ad, 100, msg, 137, ct, tag);

    for (size_t i = 0; i < 137; ++i) {
        uint8_t bad[137];
        memcpy(bad, ct, 137);
        bad[i] ^= 1;
        CHECK(!tae_open(ek, nonce, ad, 100, bad, 137, tag, pt), "tampered ct accepted");
    }
    for (size_t i = 0; i < 32; ++i) {
        uint8_t bad[32];
        memcpy(bad, tag, 32);
        bad[i] ^= 1;
        CHECK(!tae_open(ek, nonce, ad, 100, ct, 137, bad, pt), "tampered tag accepted");
    }
    for (size_t i = 0; i < 100; ++i) {
        uint8_t bad[100];
        memcpy(bad, ad, 100);
        bad[i] ^= 1;
        CHECK(!tae_open(ek, nonce, bad, 100, ct, 137, tag, pt), "tampered AD accepted");
    }
    for (size_t i = 0; i < 16; ++i) {
        uint8_t bad[16];
        memcpy(bad, nonce, 16);
        bad[i] ^= 1;
        CHECK(!tae_open(ek, bad, ad, 100, ct, 137, tag, pt), "tampered nonce accepted");
    }
    CHECK(!tae_open(ek, nonce, ad, 100, ct, 136, tag, pt), "truncated ct accepted");
}

static void test_zeroize() {
    uint8_t key[64], nonce[16], ad[64], msg[137], ct[137], tag[32], pt[137];
    for (unsigned j = 0; j < 64; ++j) key[j] = (uint8_t)(j ^ 0x5A);
    for (unsigned j = 0; j < 16; ++j) nonce[j] = (uint8_t)(0xE0 + j);
    for (unsigned j = 0; j < 64; ++j) ad[j] = (uint8_t)(j * 5 + 1);
    for (unsigned j = 0; j < 137; ++j) msg[j] = (uint8_t)(13 * j + 31);
    ExpandedKey ek;
    expand_key(key, ek);
    tae_seal(ek, nonce, ad, 64, msg, 137, ct, tag);

    uint8_t badtag[32];
    memcpy(badtag, tag, 32);
    badtag[0] ^= 1;
    memset(pt, 0xAA, sizeof(pt));
    CHECK(!tae_open(ek, nonce, ad, 64, ct, 137, badtag, pt), "bad tag accepted");
    for (unsigned j = 0; j < 137; ++j) {
        if (pt[j] != 0) {
            CHECK(false, "plaintext buffer not zeroized after failure");
            break;
        }
    }
}

static void print_sac() {
    SplitMix64 rng(0x544F524E41444F35ULL);
    const unsigned kTrials = 128;
    double ptSum[14] = {0}, keySum[14] = {0}, twkSum[14] = {0};
    unsigned ptMin[14], ptMax[14];
    for (unsigned r = 0; r < 14; ++r) { ptMin[r] = 999U; ptMax[r] = 0U; }

    for (unsigned tr = 0; tr < kTrials; ++tr) {
        uint8_t key[64], pt[64];
        for (unsigned j = 0; j < 64; ++j) {
            key[j] = (uint8_t)rng.next();
            pt[j] = (uint8_t)rng.next();
        }
        const Tweak t{ { rng.next(), rng.next(), rng.next(), rng.next() } };
        ExpandedKey ek;
        expand_key(key, ek);
        uint64_t base[14][8];
        encrypt_states(ek, t, pt, base);

        const unsigned p = (tr * 37U) % 512U;
        uint8_t pt2[64];
        memcpy(pt2, pt, 64);
        pt2[p >> 3] ^= (uint8_t)(1U << (p & 7));
        uint64_t fl[14][8];
        encrypt_states(ek, t, pt2, fl);
        for (unsigned r = 0; r < 14; ++r) {
            const unsigned d = hd8(base[r], fl[r]);
            ptSum[r] += d;
            if (d < ptMin[r]) ptMin[r] = d;
            if (d > ptMax[r]) ptMax[r] = d;
        }

        const unsigned kp = (tr * 37U) % 512U;
        uint8_t key2[64];
        memcpy(key2, key, 64);
        key2[kp >> 3] ^= (uint8_t)(1U << (kp & 7));
        ExpandedKey ek2;
        expand_key(key2, ek2);
        uint64_t kf[14][8];
        encrypt_states(ek2, t, pt, kf);
        for (unsigned r = 0; r < 14; ++r) keySum[r] += hd8(base[r], kf[r]);

        const unsigned tp = (tr * 37U) % 256U;
        Tweak t2 = t;
        t2.w[tp >> 6] ^= 1ULL << (tp & 63);
        uint64_t tf[14][8];
        encrypt_states(ek, t2, pt, tf);
        for (unsigned r = 0; r < 14; ++r) twkSum[r] += hd8(base[r], tf[r]);
    }

    printf("=== Round-by-round avalanche (%u trials, 512-bit HD) ===\n", kTrials);
    for (unsigned r = 0; r < 14; ++r) {
        printf("Round %2u: PT %6.2f (%5.2f%%) [%3u,%3u] | KEY %6.2f | TWK %6.2f\n",
               r + 1, ptSum[r] / kTrials, ptSum[r] / kTrials / 512.0 * 100.0,
               ptMin[r], ptMax[r], keySum[r] / kTrials, twkSum[r] / kTrials);
    }
    const double ptFinal = ptSum[13] / kTrials;
    const double keyFinal = keySum[13] / kTrials;
    const double twkFinal = twkSum[13] / kTrials;
    CHECK(ptFinal >= 236.0 && ptFinal <= 276.0, "final PT avalanche out of bounds");
    CHECK(keyFinal >= 230.0 && keyFinal <= 282.0, "final KEY avalanche out of bounds");
    CHECK(twkFinal >= 236.0 && twkFinal <= 276.0, "final TWK avalanche out of bounds");

    // F per-input-bit influence (16 random bases, round index 7).
    double infl[2] = {0, 0};
    unsigned cnt[2] = {0, 0};
    for (unsigned b = 0; b < 16; ++b) {
        const Words4 in{ { rng.next(), rng.next(), rng.next(), rng.next() } };
        const Words4 K{ { rng.next(), rng.next(), rng.next(), rng.next() } };
        const Tweak t{ { rng.next(), rng.next(), rng.next(), rng.next() } };
        uint64_t rt[14][4];
        tweak_schedule(t, rt);
        const Words4 o0 = feistel_f(in, K, rt[7], 7);
        for (unsigned pos = 0; pos < 256; ++pos) {
            Words4 in2 = in;
            in2.w[pos >> 6] ^= 1ULL << (pos & 63);
            const Words4 o1 = feistel_f(in2, K, rt[7], 7);
            unsigned d = 0;
            for (unsigned i = 0; i < 4; ++i)
                d += (unsigned)__builtin_popcountll(o0.w[i] ^ o1.w[i]);
            const unsigned half = ((pos & 63) < 32) ? 0u : 1u;
            infl[half] += d;
            ++cnt[half];
        }
    }
    printf("=== F per-input-bit output HD: half A %.2f, half B %.2f (ideal 128.0) ===\n",
           infl[0] / cnt[0], infl[1] / cnt[1]);
    CHECK(infl[0] / cnt[0] >= 90.0 && infl[0] / cnt[0] <= 166.0, "F influence half A out of bounds");
    CHECK(infl[1] / cnt[1] >= 90.0 && infl[1] / cnt[1] <= 166.0, "F influence half B out of bounds");
}

int main() {
    printf("%s — self-test suite\n", kVersion);
    test_kat_raw();
    printf("[ok] KAT raw block vectors (3)\n");
    test_kat_tae();
    printf("[ok] KAT TAE vectors (6)\n");
    test_bijection();
    printf("[ok] block bijection (128 random + edge tweaks)\n");
    test_tae_roundtrip();
    printf("[ok] TAE roundtrips (lengths 0..130 x 7 AD sizes + 64 random)\n");
    test_tamper();
    printf("[ok] tamper rejection (285 flips + truncation)\n");
    test_zeroize();
    printf("[ok] zeroize-on-failure\n");
    print_sac();
    printf("[ok] SAC/avalanche suite\n");

    if (g_fail != 0) {
        printf("\n%d FAILURE(S)\n", g_fail);
        return 1;
    }
    printf("\nALL TESTS PASSED\n");
    return 0;
}
