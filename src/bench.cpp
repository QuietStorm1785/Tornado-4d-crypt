// ============================================================================
// src/bench.cpp — scalar constant-time throughput measurement for E_K^T
// (evidence base for SPEC-DECISIONS GD-10 / spec erratum E-6).
// ============================================================================
#include "tornado4d.hpp"
#include <cstdio>

#if defined(__x86_64__) || defined(__i386__)
#include <x86intrin.h>
#define T4D_HAS_TSC 1
#endif

using namespace tornado4d::v5;

int main() {
    uint8_t key[64];
    for (int j = 0; j < 64; ++j) key[j] = (uint8_t)(3 * j + 9);
    Tweak t{ { 0x1000000000000000ULL, 0, 0, 0 } };
    ExpandedKey ek;
    expand_key(key, ek);
    uint8_t pt[64], ct[64];
    for (int j = 0; j < 64; ++j) pt[j] = (uint8_t)(11 * j + 17);

    const long N = 100000;
    uint64_t acc = 0;
    for (int rep = 0; rep < 3; ++rep) {
#if defined(T4D_HAS_TSC)
        const uint64_t c0 = __rdtsc();
        for (long i = 0; i < N; ++i) {
            t.w[1] = (uint64_t)i;                 // unique tweak per block
            encrypt_block(ek, t, pt, ct);
            acc ^= ct[0] ^ ct[63];
        }
        const uint64_t c1 = __rdtsc();
        printf("run %d: %.0f TSC-cycles/block = %.1f TSC-cpb\n", rep,
               (double)(c1 - c0) / (double)N,
               (double)(c1 - c0) / (double)(N * 64));
#else
        for (long i = 0; i < N; ++i) {
            t.w[1] = (uint64_t)i;
            encrypt_block(ek, t, pt, ct);
            acc ^= ct[0] ^ ct[63];
        }
        printf("run %d: completed (no cycle counter on this platform)\n", rep);
#endif
    }
    (void)acc;
    return 0;
}
