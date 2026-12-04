// ============================================================================
// src/nist_aead.cpp — NIST-compatible C-linkage wrapper for Tornado-4D-TAE
// ============================================================================
#include "nist_api.h"
#include "tornado4d.hpp"

#if defined(T4D_USE_AVX2)
#include "tornado4d_avx2.hpp"
#endif

extern "C" {

int crypto_aead_encrypt(
    unsigned char *c, unsigned long long *clen,
    const unsigned char *m, unsigned long long mlen,
    const unsigned char *ad, unsigned long long adlen,
    const unsigned char *nsec,
    const unsigned char *npub,
    const unsigned char *k)
{
    (void)nsec;
    tornado4d::v5::ExpandedKey ek;
    tornado4d::v5::expand_key(k, ek);

#if defined(T4D_USE_AVX2)
    tornado4d::v5::avx2::tae_seal(
        ek, npub,
        ad, (size_t)adlen,
        m, (size_t)mlen,
        c, c + mlen);
#else
    tornado4d::v5::tae_seal(
        ek, npub,
        ad, (size_t)adlen,
        m, (size_t)mlen,
        c, c + mlen);
#endif

    tornado4d::v5::secure_zero(&ek, sizeof(ek));
    *clen = mlen + CRYPTO_ABYTES;
    return 0;
}

int crypto_aead_decrypt(
    unsigned char *m, unsigned long long *mlen,
    unsigned char *nsec,
    const unsigned char *c, unsigned long long clen,
    const unsigned char *ad, unsigned long long adlen,
    const unsigned char *npub,
    const unsigned char *k)
{
    (void)nsec;
    if (clen < CRYPTO_ABYTES) return -1;

    const unsigned long long pt_len = clen - CRYPTO_ABYTES;
    tornado4d::v5::ExpandedKey ek;
    tornado4d::v5::expand_key(k, ek);

    bool ok = false;
#if defined(T4D_USE_AVX2)
    ok = tornado4d::v5::avx2::tae_open(
        ek, npub,
        ad, (size_t)adlen,
        c, (size_t)pt_len,
        c + pt_len, m);
#else
    ok = tornado4d::v5::tae_open(
        ek, npub,
        ad, (size_t)adlen,
        c, (size_t)pt_len,
        c + pt_len, m);
#endif

    tornado4d::v5::secure_zero(&ek, sizeof(ek));
    if (!ok) {
        *mlen = 0;
        return -1;
    }
    *mlen = pt_len;
    return 0;
}

} // extern "C"
