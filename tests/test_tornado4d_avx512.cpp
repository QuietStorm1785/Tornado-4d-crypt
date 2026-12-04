// ============================================================================
// tests/test_tornado4d_avx512.cpp — AVX-512 8-way kernel differential tests
// ============================================================================
// Requires AVX512F + AVX512BW. On a host without AVX-512 this prints SKIP and
// exits 0 (so the target is harmless in CI on any machine). Run on Ice Lake /
// Skylake-Server (or under an emulator that implements AVX-512) to validate.
// ============================================================================
#include "tornado4d_avx512.hpp"
#include <cstdio>
#include <cstring>
#include <vector>

using namespace tornado4d::v5;
namespace a512 = tornado4d::v5::avx512;

static int g_fail = 0;
#define CHECK(c,m) do { if (!(c)) { printf("  FAIL: %s\n",m); ++g_fail; } } while(0)

struct SM64 { uint64_t s; SM64(uint64_t x):s(x){}
  uint64_t n(){s+=0x9E3779B97F4A7C15ULL;uint64_t z=s;
    z=(z^(z>>30))*0xBF58476D1CE4E5B9ULL; z=(z^(z>>27))*0x94D049BB133111EBULL;
    return z^(z>>31);} };

// Core kernel differential (encrypt_block_x8 / decrypt_block_x8 vs scalar).
static void t_kernel() {
  long m = a512::count_mismatches(2000);
  CHECK(m==0, "x8 kernel vs scalar");
  printf("  x8 kernel:   %s (%ld)\n", m==0?"PASS":"FAIL", m);
}

// Batch wrapper (8-way + scalar tail) vs scalar, for several block counts.
static void t_batch() {
  SM64 rng(0xA5512BA7C40001ULL);
  long m = 0;
  const size_t counts[] = {1, 7, 8, 9, 15, 16, 17, 64, 100, 257};
  for (size_t ci = 0; ci < sizeof(counts)/sizeof(counts[0]); ++ci) {
    const size_t n = counts[ci];
    uint8_t key[64];
    for (auto& b : key) b = (uint8_t)rng.n();
    ExpandedKey ek; expand_key(key, ek);
    std::vector<uint8_t> pt(n*64), out(n*64), ref(n*64), back(n*64);
    std::vector<uint64_t> flat(n*4);
    for (size_t b = 0; b < n; ++b) {
      for (int j = 0; j < 64; ++j) pt[b*64+j] = (uint8_t)rng.n();
      for (int j = 0; j < 4; ++j) flat[b*4+j] = rng.n();
    }
    const uint64_t (*tweaks)[4] = reinterpret_cast<const uint64_t(*)[4]>(flat.data());
    a512::encrypt_blocks(ek, tweaks, pt.data(), n, out.data());
    for (size_t b = 0; b < n; ++b) {
      Tweak t; t.w[0]=flat[b*4+0]; t.w[1]=flat[b*4+1];
      t.w[2]=flat[b*4+2]; t.w[3]=flat[b*4+3];
      tornado4d::v5::encrypt_block(ek, t, pt.data()+b*64, ref.data()+b*64);
    }
    if (memcmp(out.data(), ref.data(), n*64) != 0) { ++m; printf("    n=%zu ct mismatch\n", n); }
    a512::decrypt_blocks(ek, tweaks, out.data(), n, back.data());
    if (memcmp(back.data(), pt.data(), n*64) != 0) { ++m; printf("    n=%zu pt mismatch\n", n); }
  }
  CHECK(m==0, "x8 batch vs scalar");
  printf("  x8 batch:    %s (%ld)\n", m==0?"PASS":"FAIL", m);
}

int main() {
  printf("=== Tornado-4D AVX-512 (8-way) Test Suite ===\n\n");
  if (!a512::cpu_supports_avx512()) {
    printf("  SKIP: host has no AVX512F+AVX512BW. Run on Ice Lake / Skylake-Server.\n");
    return 0;
  }
  t_kernel();
  t_batch();
  printf("\n=== %s ===\n", g_fail==0?"ALL PASSED":"SOME TESTS FAILED");
  return g_fail!=0;
}