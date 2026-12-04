// ============================================================================
// tests/test_tornado4d_avx2.cpp -- AVX2 kernel + KDF self-test suite
// Compile: g++ -std=c++20 -O2 -Iinclude -Itests -mavx2 tests/test_tornado4d_avx2.cpp
// Or:      make test_avx2
// ============================================================================
#include "tornado4d_avx2.hpp"
#include "tornado4d_kdf.hpp"
#include "kat_tornado4d_v5.hpp"
#include <cstdio>
#include <cstring>
using namespace tornado4d::v5::avx2;

static int g_fail = 0;
#define CHECK(c,m) do { if (!(c)) { printf("  FAIL: %s\n",m); ++g_fail; } } while(0)

struct SM64 { uint64_t s;
  explicit SM64(uint64_t sd):s(sd){}
  uint64_t nxt() { s+=0x9E3779B97F4A7C15ULL;
    uint64_t z=s; z=(z^(z>>30))*0xBF58476D1CE4E5B9ULL;
    z=(z^(z>>27))*0x94D049BB133111EBULL; return z^(z>>31); } };

static void t1_barrett() {
  long m = count_barrett_mismatches();
  CHECK(m==0,"barrett16"); printf("  barrett16:   %s (%ld)\n",m==0?"PASS":"FAIL",m); }

static void t2_split() {
  __m256i idx=_mm256_set_epi16(15,14,13,12,11,10,9,8,7,6,5,4,3,2,1,0);
  uint16_t u[16],h[16]; long m=0;
  for(uint32_t b=0;b<65536;b+=16) {
    __m256i v=_mm256_add_epi16(_mm256_set1_epi16((short)(uint16_t)b),idx);
    __m256i hv,uv; split16(v,hv,uv);
    _mm256_storeu_si256((__m256i*)u,uv); _mm256_storeu_si256((__m256i*)h,hv);
    for(unsigned i=0;i<16;++i) {
      uint32_t x=b+i;
      if((uint32_t)h[i]!=x/3329||(uint32_t)u[i]!=x%3329) ++m; } }
  CHECK(m==0,"split16"); printf("  split16:     %s (%ld)\n",m==0?"PASS":"FAIL",m); }

static void t3_modmul() {
  long m = count_modmul_mismatches();
  CHECK(m==0,"mod_mul16"); printf("  mod_mul16:   %s (%ld)\n",m==0?"PASS":"FAIL",m); }

static void t4_cordic() {
  SM64 rng(0xC0FFEE01); long m=0;
  for(unsigned t=0;t<500;++t) {
    uint64_t blk[4][4];
    for(unsigned b=0;b<4;++b) for(unsigned w=0;w<4;++w) blk[b][w]=rng.nxt();
    __m256i X[4]; for(unsigned w=0;w<4;++w)
      X[w]=_mm256_set_epi64x(blk[3][w],blk[2][w],blk[1][w],blk[0][w]);
    unsigned rr=(unsigned)(rng.nxt()%14); __m256i Y[4];
    cordic_g_x4(X,rr,Y);
    uint64_t out[4][4]; for(unsigned w=0;w<4;++w) {
      uint64_t tmp[4]; _mm256_storeu_si256((__m256i*)tmp,Y[w]);
      for(unsigned b=0;b<4;++b) out[b][w]=tmp[b]; }
    for(unsigned b=0;b<4;++b) {
      uint64_t sY[4]; tornado4d::v5::cordic_g(blk[b],rr,sY);
      for(unsigned w=0;w<4;++w) if(out[b][w]!=sY[w]) ++m; } }
  CHECK(m==0,"cordic_g_x4"); printf("  cordic_g_x4: %s (%ld)\n",m==0?"PASS":"FAIL",m); }

static void t5_feistel() {
  SM64 rng(0xFEE1DEAD); long m=0;
  for(unsigned t=0;t<200;++t) {
    uint64_t rb[4][4];
    for(unsigned b=0;b<4;++b) for(unsigned w=0;w<4;++w) rb[b][w]=rng.nxt();
    __m256i R[4]; for(unsigned w=0;w<4;++w)
      R[w]=_mm256_set_epi64x(rb[3][w],rb[2][w],rb[1][w],rb[0][w]);
    unsigned rr=(unsigned)(rng.nxt()%14);
    tornado4d::v5::Words4 rk{{rng.nxt(),rng.nxt(),rng.nxt(),rng.nxt()}};
    uint64_t td[4][4];
    for(unsigned b=0;b<4;++b) for(unsigned w=0;w<4;++w) td[b][w]=rng.nxt();
    __m256i rt[4]; for(unsigned w=0;w<4;++w)
      rt[w]=_mm256_set_epi64x(td[3][w],td[2][w],td[1][w],td[0][w]);
    __m256i F[4]; feistel_f_x4(R,rk,rt,rr,F);
    uint64_t fo[4][4]; for(unsigned w=0;w<4;++w) {
      uint64_t tmp[4]; _mm256_storeu_si256((__m256i*)tmp,F[w]);
      for(unsigned b=0;b<4;++b) fo[b][w]=tmp[b]; }
    for(unsigned b=0;b<4;++b) {
      tornado4d::v5::Words4 ri{{rb[b][0],rb[b][1],rb[b][2],rb[b][3]}};
      uint64_t rtw[4]={td[b][0],td[b][1],td[b][2],td[b][3]};
      tornado4d::v5::Words4 fs=tornado4d::v5::feistel_f(ri,rk,rtw,rr);
      for(unsigned w=0;w<4;++w) if(fo[b][w]!=fs.w[w]) ++m; } }
  CHECK(m==0,"feistel_f_x4"); printf("  feistel_f_x4:%s (%ld)\n",m==0?"PASS":"FAIL",m); }

static void t6_block() {
  SM64 rng(0xAABBCCDD); long m=0;
  for(unsigned t=0;t<200;++t) {
    uint8_t k[64]; for(unsigned j=0;j<64;++j) k[j]=(uint8_t)rng.nxt();
    tornado4d::v5::ExpandedKey ek; tornado4d::v5::expand_key(k,ek);
    uint8_t pt[4][64]; tornado4d::v5::Tweak tw[4];
    for(unsigned b=0;b<4;++b) {
      for(unsigned j=0;j<64;++j) pt[b][j]=(uint8_t)rng.nxt();
      tw[b].w[0]=rng.nxt(); tw[b].w[1]=rng.nxt();
      tw[b].w[2]=rng.nxt(); tw[b].w[3]=rng.nxt(); }
    uint8_t cx[4][64]; encrypt_block_x4(ek,tw,pt[0],cx[0]);
    for(unsigned b=0;b<4;++b) {
      uint8_t cs[64]; tornado4d::v5::encrypt_block(ek,tw[b],pt[b],cs);
      for(unsigned j=0;j<64;++j) if(cx[b][j]!=cs[j]) ++m; }
    uint8_t pb[4][64]; decrypt_block_x4(ek,tw,cx[0],pb[0]);
    for(unsigned b=0;b<4;++b) for(unsigned j=0;j<64;++j)
      if(pb[b][j]!=pt[b][j]) ++m; }
  CHECK(m==0,"enc/dec x4"); printf("  block_x4:    %s (%ld)\n",m==0?"PASS":"FAIL",m); }

static void t7_tae() {
  SM64 rng(0x5555AAAA); long m=0; uint8_t k[64];
  // Cover small, boundary (255/256/257/512/513), and large (>1024) sizes
  // so the 4-block AVX2 AD and message loops are thoroughly exercised.
  const size_t sizes[] = {0, 1, 63, 64, 65, 191, 192, 255, 256, 257, 320, 511, 512, 513, 777, 1024, 1100};
  const size_t nsizes = sizeof(sizes)/sizeof(sizes[0]);
  uint8_t ad[1200], msg[1200], c1[1200], c2[1200], pt[1200], t1[32], t2[32];
  for (size_t si = 0; si < nsizes; ++si) {
    for (unsigned j = 0; j < 64; ++j) k[j] = (uint8_t)rng.nxt();
    tornado4d::v5::ExpandedKey ek; tornado4d::v5::expand_key(k, ek);
    uint8_t n[16]; for (unsigned j = 0; j < 16; ++j) n[j] = (uint8_t)rng.nxt();
    const size_t al = sizes[si];
    const size_t ml = sizes[(si * 3 + 5) % nsizes];
    for (size_t j = 0; j < al; ++j) ad[j] = (uint8_t)rng.nxt();
    for (size_t j = 0; j < ml; ++j) msg[j] = (uint8_t)rng.nxt();
    tornado4d::v5::avx2::tae_seal(ek, n, ad, al, msg, ml, c1, t1);
    tornado4d::v5::tae_seal(ek, n, ad, al, msg, ml, c2, t2);
    for (size_t j = 0; j < ml; ++j) if (c1[j] != c2[j]) ++m;
    for (size_t j = 0; j < 32; ++j) if (t1[j] != t2[j]) ++m;
    // Open (out-of-place)
    bool ok = tornado4d::v5::avx2::tae_open(ek, n, ad, al, c1, ml, t1, pt);
    if (!ok) ++m;
    for (size_t j = 0; j < ml; ++j) if (pt[j] != msg[j]) ++m;
    // In-place seal + open
    memcpy(pt, msg, ml);
    tornado4d::v5::avx2::tae_seal(ek, n, ad, al, pt, ml, pt, t2);
    for (size_t j = 0; j < ml; ++j) if (pt[j] != c1[j]) ++m;
    for (size_t j = 0; j < 32; ++j) if (t2[j] != t1[j]) ++m;
    ok = tornado4d::v5::avx2::tae_open(ek, n, ad, al, pt, ml, t2, pt);
    if (!ok) ++m;
    for (size_t j = 0; j < ml; ++j) if (pt[j] != msg[j]) ++m;
    // Tamper rejection + zeroize-on-failure
    t2[0] ^= 0x01;
    ok = tornado4d::v5::avx2::tae_open(ek, n, ad, al, c1, ml, t2, pt);
    if (ok) ++m;
    for (size_t j = 0; j < ml; ++j) if (pt[j] != 0) ++m;
  }
  CHECK(m==0,"tae x4"); printf("  tae_x4:      %s (%ld)\n",m==0?"PASS":"FAIL",m); }

static void t8_kat() {
  long m = 0;
  tornado4d::v5::ExpandedKey ek;
  for (size_t batch = 0; batch < 3; batch += 4) {
    tornado4d::v5::Tweak t4[4];
    uint8_t in[256], out[256];
    for (unsigned b = 0; b < 4; ++b) {
      size_t idx = (batch + b < 3) ? batch + b : 2;
      memcpy(in + b*64, tornado4d::v5::kat::kRaw[idx].pt.data(), 64);
      for (unsigned w = 0; w < 4; ++w)
        t4[b].w[w] = tornado4d::v5::load64_le(tornado4d::v5::kat::kRaw[idx].tweak.data() + 8*w); }
    tornado4d::v5::expand_key(tornado4d::v5::kat::kRaw[0].key.data(), ek);
    encrypt_block_x4(ek, t4, in, out);
    for (unsigned b = 0; b < 4 && batch + b < 3; ++b) {
      size_t idx = batch + b;
      for (size_t j = 0; j < 64; ++j)
        if (out[b*64 + j] != tornado4d::v5::kat::kRaw[idx].ct[j]) ++m; }
    decrypt_block_x4(ek, t4, out, in);
    for (unsigned b = 0; b < 4 && batch + b < 3; ++b) {
      size_t idx = batch + b;
      for (size_t j = 0; j < 64; ++j)
        if (in[b*64 + j] != tornado4d::v5::kat::kRaw[idx].pt[j]) ++m; } }
  for (size_t i = 0; i < 6; ++i) {
    uint8_t ct[200], tag[32], pt[200];
    tornado4d::v5::expand_key(tornado4d::v5::kat::kTae[i].key.data(), ek);
    tornado4d::v5::avx2::tae_seal(ek,
        tornado4d::v5::kat::kTae[i].nonce.data(),
        tornado4d::v5::kat::kTae[i].ad.data(),
        tornado4d::v5::kat::kTae[i].ad_len,
        tornado4d::v5::kat::kTae[i].msg.data(),
        tornado4d::v5::kat::kTae[i].msg_len, ct, tag);
    for (size_t j = 0; j < tornado4d::v5::kat::kTae[i].msg_len; ++j)
      if (ct[j] != tornado4d::v5::kat::kTae[i].ct[j]) ++m;
    for (size_t j = 0; j < 32; ++j)
      if (tag[j] != tornado4d::v5::kat::kTae[i].tag[j]) ++m;
    bool ok = tornado4d::v5::avx2::tae_open(ek,
        tornado4d::v5::kat::kTae[i].nonce.data(),
        tornado4d::v5::kat::kTae[i].ad.data(),
        tornado4d::v5::kat::kTae[i].ad_len,
        tornado4d::v5::kat::kTae[i].ct.data(),
        tornado4d::v5::kat::kTae[i].msg_len,
        tornado4d::v5::kat::kTae[i].tag.data(), pt);
    if (!ok) ++m;
    for (size_t j = 0; j < tornado4d::v5::kat::kTae[i].msg_len; ++j)
      if (pt[j] != tornado4d::v5::kat::kTae[i].msg[j]) ++m; }
  CHECK(m==0,"KAT vectors");
  printf("  KAT vectors: %s (%ld)\n", m==0?"PASS":"FAIL", m); }

static void t9_kdf() {
  long m = 0;
  uint8_t s1[16], s2[16], k1[64], k2[64], k3[64];
  for (unsigned i = 0; i < 16; ++i) { s1[i] = (uint8_t)(i + 1); s2[i] = (uint8_t)(i + 2); }

  // Determinism
  const char* pw = "correct horse battery staple";
  if (!tornado4d::v5::kdf::derive(64, 2, (const uint8_t*)pw, strlen(pw), s1, k1)) ++m;
  if (!tornado4d::v5::kdf::derive(64, 2, (const uint8_t*)pw, strlen(pw), s1, k2)) ++m;
  if (memcmp(k1, k2, 64) != 0) ++m;

  // Salt sensitivity
  if (!tornado4d::v5::kdf::derive(64, 2, (const uint8_t*)pw, strlen(pw), s2, k3)) ++m;
  if (memcmp(k1, k3, 64) == 0) ++m;

  // Parameter sensitivity (passes)
  if (!tornado4d::v5::kdf::derive(64, 3, (const uint8_t*)pw, strlen(pw), s1, k3)) ++m;
  if (memcmp(k1, k3, 64) == 0) ++m;

  // Long passwords (> 64 bytes) differing only at byte 70 must produce different keys
  uint8_t long1[80], long2[80];
  memset(long1, 'A', sizeof(long1));
  memset(long2, 'A', sizeof(long2));
  long2[70] = 'B';
  if (!tornado4d::v5::kdf::derive(64, 2, long1, sizeof(long1), s1, k1)) ++m;
  if (!tornado4d::v5::kdf::derive(64, 2, long2, sizeof(long2), s1, k2)) ++m;
  if (memcmp(k1, k2, 64) == 0) ++m;

  // Trailing-zero distinction ("abc" vs "abc\0")
  const uint8_t a3[3] = {'a','b','c'};
  const uint8_t a4[4] = {'a','b','c', 0};
  if (!tornado4d::v5::kdf::derive(64, 2, a3, 3, s1, k1)) ++m;
  if (!tornado4d::v5::kdf::derive(64, 2, a4, 4, s1, k2)) ++m;
  if (memcmp(k1, k2, 64) == 0) ++m;

  // Invalid params must fail and zeroize output
  memset(k1, 0xAA, 64);
  if (tornado4d::v5::kdf::derive(64, 0, a3, 3, s1, k1)) ++m;
  for (int i = 0; i < 64; ++i) if (k1[i] != 0) ++m;
  if (tornado4d::v5::kdf::derive(0, 2, a3, 3, s1, k1)) ++m;

  CHECK(m==0,"kdf");
  printf("  kdf:         %s (%ld)\n", m==0?"PASS":"FAIL", m); }

int main() {
  printf("=== AVX2 Kernel + KDF Test Suite ===\n\n");
  t1_barrett(); t2_split(); t3_modmul();
  t4_cordic(); t5_feistel(); t6_block(); t7_tae(); t8_kat(); t9_kdf();
  printf("\n=== %s ===\n",g_fail==0?"ALL PASSED":"SOME TESTS FAILED");
  return g_fail!=0;
}
