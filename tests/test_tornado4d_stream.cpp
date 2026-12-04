// ============================================================================
// tests/test_tornado4d_stream.cpp — scalar-runnable KDF + streaming TAE tests
// ============================================================================
// Built WITHOUT -mavx2 (see `make test_stream`): exercises the scalar fallback
// inside avx2::encrypt_blocks/decrypt_blocks, so the incremental AEAD and KDF
// are covered on non-AVX2 hosts and portable builds.
// ============================================================================
#include "tornado4d.hpp"
#include "tornado4d_kdf.hpp"
#include "tornado4d_stream.hpp"
#include "kat_tornado4d_v5.hpp"
#include <cstdio>
#include <cstring>
#include <vector>

using namespace tornado4d::v5;

static int g_fail = 0;
#define CHECK(c,m) do { if (!(c)) { printf("  FAIL: %s\n",m); ++g_fail; } } while(0)

struct SM64 { uint64_t s; SM64(uint64_t x):s(x){}
  uint64_t n(){s+=0x9E3779B97F4A7C15ULL;uint64_t z=s;
    z=(z^(z>>30))*0xBF58476D1CE4E5B9ULL; z=(z^(z>>27))*0x94D049BB133111EBULL;
    return z^(z>>31);} };

// Streaming seal == one-shot tae_seal, and streaming open recovers the
// message — for arbitrary chunk boundaries (incl. >64-block chunks).
static void t_stream_equiv() {
  SM64 rng(0x53545245414d30ULL);
  long m = 0;
  const size_t sizes[] = {0,1,2,63,64,65,127,128,129,191,192,193,255,256,257,
                          1000,4095,4096,4097,8192,65536,65537,100000,1048576};
  const size_t ns = sizeof(sizes)/sizeof(sizes[0]);
  uint8_t key[64], nonce[16];
  for (unsigned i=0;i<64;++i) key[i]=(uint8_t)rng.n();
  for (unsigned i=0;i<16;++i) nonce[i]=(uint8_t)rng.n();
  ExpandedKey ek; expand_key(key, ek);
  uint8_t ad[64];

  for (size_t si=0; si<ns; ++si) {
    const size_t ml = sizes[si];
    const size_t al = sizes[(si*7+3)%ns] % 65;
    for (size_t i=0;i<al;++i) ad[i]=(uint8_t)rng.n();
    std::vector<uint8_t> msg(ml), ct1(ml), pt1(ml);
    for (size_t i=0;i<ml;++i) msg[i]=(uint8_t)rng.n();
    uint8_t tag1[32];
    tae_seal(ek, nonce, ad, al, msg.data(), ml, ct1.data(), tag1);
    if (!tae_open(ek, nonce, ad, al, ct1.data(), ml, tag1, pt1.data())) ++m;
    if (memcmp(pt1.data(), msg.data(), ml) != 0) ++m;

    std::vector<uint8_t> ct2(ml + 64);
    stream::SealCtx sc; stream::seal_init(sc, ek, nonce);
    stream::seal_aad(sc, ad, al);
    size_t off=0, w=0;
    while (off < ml) { size_t ch = 1 + (rng.n()%200000); if (ch>ml-off) ch=ml-off;
      w += stream::seal_update(sc, msg.data()+off, ch, ct2.data()+w); off+=ch; }
    uint8_t tail[64], tag2[32];
    { size_t t = stream::seal_final(sc, tail, sizeof(tail), tag2);
      memcpy(ct2.data()+w, tail, t); w += t; }
    if (w != ml) { ++m; printf("    ml=%zu: len w=%zu\n", ml, w); }
    if (memcmp(ct2.data(), ct1.data(), ml) != 0) { ++m; printf("    ml=%zu: ct mismatch\n", ml); }
    if (memcmp(tag2, tag1, 32) != 0) { ++m; printf("    ml=%zu: tag mismatch\n", ml); }

    stream::OpenCtx oc; stream::open_init(oc, ek, nonce);
    stream::open_aad(oc, ad, al);
    std::vector<uint8_t> pt2(ml + 64);
    off=0; w=0;
    while (off < ml) { size_t ch = 1 + (rng.n()%200000); if (ch>ml-off) ch=ml-off;
      w += stream::open_update(oc, ct1.data()+off, ch, pt2.data()+w); off+=ch; }
    uint8_t otail[64];
    bool ok = stream::open_final(oc, otail, sizeof(otail), tag1);
    memcpy(pt2.data()+w, otail, ml-w);
    if (!ok) ++m;
    if (memcmp(pt2.data(), msg.data(), ml) != 0) ++m;
  }
  CHECK(m==0,"stream vs one-shot"); printf("  stream equiv: %s (%ld)\n",m==0?"PASS":"FAIL",m);
}

// Worst-case chunking: one byte per update call.
static void t_stream_bytewise() {
  SM64 rng(0x4249544557495345ULL);
  long m = 0;
  uint8_t key[64], nonce[16];
  for (unsigned i=0;i<64;++i) key[i]=(uint8_t)rng.n();
  for (unsigned i=0;i<16;++i) nonce[i]=(uint8_t)rng.n();
  ExpandedKey ek; expand_key(key, ek);
  const size_t ml = 333;
  std::vector<uint8_t> msg(ml), ct1(ml), ct2(ml+64), pt2(ml+64);
  uint8_t tag1[32];
  for (size_t i=0;i<ml;++i) msg[i]=(uint8_t)rng.n();
  tae_seal(ek, nonce, nullptr, 0, msg.data(), ml, ct1.data(), tag1);
  stream::SealCtx sc; stream::seal_init(sc, ek, nonce);
  size_t w=0;
  for (size_t i=0;i<ml;++i) w += stream::seal_update(sc, msg.data()+i, 1, ct2.data()+w);
  uint8_t tail[64], tag2[32];
  { size_t t = stream::seal_final(sc, tail, sizeof(tail), tag2);
    memcpy(ct2.data()+w, tail, t); w += t; }
  if (w != ml || memcmp(ct2.data(), ct1.data(), ml) || memcmp(tag2, tag1, 32)) ++m;
  stream::OpenCtx oc; stream::open_init(oc, ek, nonce);
  w=0;
  for (size_t i=0;i<ml;++i) w += stream::open_update(oc, ct1.data()+i, 1, pt2.data()+w);
  uint8_t otail[64];
  bool ok = stream::open_final(oc, otail, sizeof(otail), tag1);
  memcpy(pt2.data()+w, otail, ml-w);
  if (!ok || memcmp(pt2.data(), msg.data(), ml)) ++m;
  CHECK(m==0,"byte-wise streaming"); printf("  byte-wise:    %s (%ld)\n",m==0?"PASS":"FAIL",m);
}

// KDF determinism, sensitivity, long passwords, invalid params.
static void t_kdf() {
  long m = 0;
  uint8_t s1[16], s2[16], k1[64], k2[64];
  for (unsigned i=0;i<16;++i){ s1[i]=(uint8_t)(i+1); s2[i]=(uint8_t)(i+9); }
  const char* pw = "a moderate passphrase";
  if (!kdf::derive(64, 2, (const uint8_t*)pw, strlen(pw), s1, k1)) ++m;
  if (!kdf::derive(64, 2, (const uint8_t*)pw, strlen(pw), s1, k2)) ++m;
  if (memcmp(k1,k2,64)) ++m;                                   // deterministic
  if (!kdf::derive(64, 2, (const uint8_t*)pw, strlen(pw), s2, k2)) ++m;
  if (!memcmp(k1,k2,64)) ++m;                                  // salt-sensitive
  if (!kdf::derive(64, 3, (const uint8_t*)pw, strlen(pw), s1, k2)) ++m;
  if (!memcmp(k1,k2,64)) ++m;                                  // passes-sensitive
  uint8_t l1[100], l2[100];
  memset(l1,'x',100); memset(l2,'x',100); l2[98]='y';
  if (!kdf::derive(64, 2, l1, 100, s1, k1)) ++m;              // >64-byte pw
  if (!kdf::derive(64, 2, l2, 100, s1, k2)) ++m;
  if (!memcmp(k1,k2,64)) ++m;
  memset(k1, 0xAA, 64);
  if (kdf::derive(64, 0, l1, 100, s1, k1)) ++m;               // passes==0 rejected
  for (int i=0;i<64;++i) if (k1[i]) ++m;                       // zeroized on failure
  CHECK(m==0,"kdf"); printf("  kdf:          %s (%ld)\n",m==0?"PASS":"FAIL",m);
}

// Streaming over the committed KAT vectors must reproduce them byte-for-byte.
static void t_kat_stream() {
  long m = 0;
  ExpandedKey ek;
  for (const auto& tc : kat::kTae) {
    expand_key(tc.key.data(), ek);
    std::vector<uint8_t> ct(tc.msg_len + 64);
    stream::SealCtx sc; stream::seal_init(sc, ek, tc.nonce.data());
    stream::seal_aad(sc, tc.ad.data(), tc.ad_len);
    size_t off=0, w=0;
    while (off < tc.msg_len) {
      size_t ch = 7 + (off % 50);
      if (ch > tc.msg_len-off) ch = tc.msg_len-off;
      w += stream::seal_update(sc, tc.msg.data()+off, ch, ct.data()+w);
      off += ch;
    }
    uint8_t tail[64], tag[32];
    { size_t t = stream::seal_final(sc, tail, sizeof(tail), tag);
      memcpy(ct.data()+w, tail, t); w += t; }
    if (w != tc.msg_len) ++m;
    if (memcmp(ct.data(), tc.ct.data(), tc.msg_len) != 0) ++m;
    if (memcmp(tag, tc.tag.data(), 32) != 0) ++m;
  }
  CHECK(m==0,"stream over KAT"); printf("  KAT stream:   %s (%ld)\n",m==0?"PASS":"FAIL",m);
}

int main() {
  printf("=== Tornado-4D Stream + KDF Test Suite (scalar) ===\n\n");
  t_stream_equiv();
  t_stream_bytewise();
  t_kdf();
  t_kat_stream();
  printf("\n=== %s ===\n", g_fail==0?"ALL PASSED":"SOME TESTS FAILED");
  return g_fail!=0;
}
