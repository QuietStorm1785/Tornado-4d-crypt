// ============================================================================
// src/bench.cpp — scalar + AVX2 throughput measurement for E_K^T
// (evidence base for SPEC-DECISIONS GD-10 / spec erratum E-6).
// ============================================================================
// Compile without flags for scalar-only bench.
// Compile with -mavx2 (make bench_avx2) to also measure AVX2 x4 throughput.
// ============================================================================
#include "tornado4d.hpp"
#include <cstdio>

#if defined(__x86_64__) || defined(__i386__)
#include <x86intrin.h>
#define T4D_HAS_TSC 1
#endif

#if defined(__AVX2__)
#include "tornado4d_avx2.hpp"
#define T4D_HAS_AVX2 1
#endif

using namespace tornado4d::v5;

static double bench_scalar() {
    uint8_t key[64];
    for (int j = 0; j < 64; ++j) key[j] = (uint8_t)(3 * j + 9);
    Tweak t{ { 0x1000000000000000ULL, 0, 0, 0 } };
    ExpandedKey ek;
    expand_key(key, ek);
    uint8_t pt[64], ct[64];
    for (int j = 0; j < 64; ++j) pt[j] = (uint8_t)(11 * j + 17);

    const long N = 100000;
    uint64_t acc = 0;
    double avg_cycles = 0;
    printf("--- Scalar ---\n");
    for (int rep = 0; rep < 3; ++rep) {
#if defined(T4D_HAS_TSC)
        const uint64_t c0 = __rdtsc();
        for (long i = 0; i < N; ++i) {
            t.w[1] = (uint64_t)i;
            encrypt_block(ek, t, pt, ct);
            acc ^= ct[0] ^ ct[63];
        }
        const uint64_t c1 = __rdtsc();
        double cycles = (double)(c1 - c0) / (double)N;
        printf("  run %d: %.0f cycles/block  (%.1f cpb)\n", rep,
               cycles, cycles / 64.0);
        avg_cycles += cycles;
#else
        for (long i = 0; i < N; ++i) {
            t.w[1] = (uint64_t)i;
            encrypt_block(ek, t, pt, ct);
            acc ^= ct[0] ^ ct[63];
        }
        printf("  run %d: completed (no cycle counter)\n", rep);
#endif
    }
    (void)acc;
    avg_cycles /= 3.0;
    return avg_cycles;
}

#if defined(T4D_HAS_AVX2)
static void bench_avx2(double scalar_cycles) {
    uint8_t key[64];
    for (int j = 0; j < 64; ++j) key[j] = (uint8_t)(3 * j + 9);
    ExpandedKey ek;
    expand_key(key, ek);
    // 4 blocks of test data
    uint8_t pt[256], ct[256];
    for (int j = 0; j < 256; ++j) pt[j] = (uint8_t)(11 * j + 17);

    // Precompute tweaks for each batch of 4 blocks
    uint64_t tweak_arr[4][4];
    const long N4 = 25000;   // 25000 batches × 4 = 100000 blocks
    uint64_t acc = 0;

    double avg_cycles = 0;
    printf("--- AVX2 x4 ---\n");
    for (int rep = 0; rep < 3; ++rep) {
#if defined(T4D_HAS_TSC)
        const uint64_t c0 = __rdtsc();
        for (long i = 0; i < N4; ++i) {
            // Build 4 unique tweaks
            for (unsigned b = 0; b < 4; ++b) {
                tweak_arr[b][0] = 0x1000000000000000ULL;
                tweak_arr[b][1] = (uint64_t)(i * 4 + b);
                tweak_arr[b][2] = 0;
                tweak_arr[b][3] = 0;
            }
            tornado4d::v5::avx2::encrypt_block_x4(ek,
                (tornado4d::v5::Tweak*)tweak_arr, pt, ct);
            acc ^= (uint64_t)ct[0] ^ (uint64_t)ct[255];
        }
        const uint64_t c1 = __rdtsc();
        const double total_blocks = (double)(N4 * 4);
        double cycles = (double)(c1 - c0) / total_blocks;
        printf("  run %d: %.0f cycles/block  (%.1f cpb)\n", rep,
               cycles, cycles / 64.0);
        avg_cycles += cycles;
#else
        for (long i = 0; i < N4; ++i) {
            for (unsigned b = 0; b < 4; ++b) {
                tweak_arr[b][0] = 0x1000000000000000ULL;
                tweak_arr[b][1] = (uint64_t)(i * 4 + b);
                tweak_arr[b][2] = 0;
                tweak_arr[b][3] = 0;
            }
            tornado4d::v5::avx2::encrypt_block_x4(ek,
                (tornado4d::v5::Tweak*)tweak_arr, pt, ct);
            acc ^= (uint64_t)ct[0] ^ (uint64_t)ct[255];
        }
        printf("  run %d: completed (no cycle counter)\n", rep);
#endif
    }
    (void)acc;
    avg_cycles /= 3.0;
    double speedup = scalar_cycles / avg_cycles;
    printf("  --> scalar/x4 speedup: %.1f x\n", speedup);
}
#endif

int main() {
    double scalar_cy = bench_scalar();
#if defined(T4D_HAS_AVX2)
    bench_avx2(scalar_cy);
#endif
    return 0;
}
