// ============================================================================
// src/analyze_cordic.cpp — exact differential/linear analysis of the G_3329
// layer plus standing statistical checks (SPEC-DECISIONS GD-9/GD-10, spec
// errata E-4/E-5).
// ============================================================================
// Reports:
//   1. Differential branch numbers of the explicit 4x4 CORDIC matrices
//      M_{r,j} over F_3329. The matrices are F_3329-LINEAR, so the sweep is an
//      exact statement: weight-1 inputs everywhere, weight-2 inputs for
//      r in {0, 13} across all four gamma columns.
//   2. Exact DDT columns of the mod-q lane reduction x -> x mod 3329 for
//      power-of-two XOR input differences (the differences ARX trails use).
//   3. Exact input-bit/output-bit correlations of the reduction (16 x 12).
//   4. Standing statistical checks: G output 0xFFFF spike rate (the clamp
//      non-uniformity of erratum E-5) and ciphertext byte chi-square.
//
// Runtime: the weight-2 sweep is ~0.5 billion matrix-vector products; expect
// up to ~a minute on a small VM.
#include "tornado4d.hpp"

#include <cmath>
#include <cstdint>
#include <cstdio>

using namespace tornado4d::v5;

struct RNG {
    uint64_t s;
    uint64_t next() {
        s += 0x9E3779B97F4A7C15ULL;
        uint64_t z = s;
        z = (z ^ (z >> 30)) * 0xBF58476D1CE4E5B9ULL;
        z = (z ^ (z >> 27)) * 0x94D049BB133111EBULL;
        return z ^ (z >> 31);
    }
};

static int32_t modq_i(int64_t v) {
    int64_t m = v % (int64_t)kQ;
    if (m < 0) m += (int64_t)kQ;
    return (int32_t)m;
}

// Explicit M_{r,j} = Stage1(delta) * Stage2(gamma_j) over F_3329, per spec 3.
static void cordic_matrix(unsigned r, unsigned j, int32_t M[4][4]) {
    const int32_t d = (int32_t)mod_q((r + 1U) * kGammaV[j]);
    const int32_t g = (int32_t)kGammaV[j];
    const int32_t S1[4][4] = { {1, -d, 0, 0}, {d, 1, 0, 0}, {0, 0, 1, -d}, {0, 0, d, 1} };
    const int32_t S2[4][4] = { {1, 0, -g, 0}, {0, 1, 0, -g}, {g, 0, 1, 0}, {0, g, 0, 1} };
    for (int i = 0; i < 4; ++i)
        for (int k = 0; k < 4; ++k) {
            int64_t acc = 0;
            for (int m = 0; m < 4; ++m) acc += (int64_t)S1[i][m] * S2[m][k];
            M[i][k] = modq_i(acc);
        }
}

static inline int wt4(const int32_t v[4]) {
    int w = 0;
    for (int i = 0; i < 4; ++i) if (v[i] != 0) ++w;
    return w;
}

int main() {
    printf("=== Tornado-4D v5.0: exact G_3329 analysis ===\n");

    // ---- 1. Matrix differential branch numbers -------------------------------
    int global_min = 99;
    for (unsigned r = 0; r < kRounds; ++r) {
        for (unsigned j = 0; j < 4; ++j) {
            int32_t M[4][4];
            cordic_matrix(r, j, M);
            int local_min = 99;
            // exact weight-1 sweep (all 4 unit vectors x all nonzero coeffs)
            for (int b = 0; b < 4; ++b)
                for (int32_t c = 1; c < (int32_t)kQ; ++c) {
                    int32_t dy[4];
                    for (int i = 0; i < 4; ++i)
                        dy[i] = modq_i((int64_t)M[i][b] * c);
                    const int bn = 1 + wt4(dy);
                    if (bn < local_min) local_min = bn;
                }
            // exact weight-2 sweep for representative rounds
            if (r == 0 || r == 13) {
                for (int a = 0; a < 4; ++a)
                    for (int b = a + 1; b < 4; ++b)
                        for (int32_t ca = 1; ca < (int32_t)kQ; ++ca)
                            for (int32_t cb = 1; cb < (int32_t)kQ; ++cb) {
                                int32_t dy[4];
                                for (int i = 0; i < 4; ++i)
                                    dy[i] = modq_i((int64_t)M[i][a] * ca + (int64_t)M[i][b] * cb);
                                const int bn = 2 + wt4(dy);
                                if (bn < local_min) local_min = bn;
                            }
            }
            if (local_min < global_min) global_min = local_min;
        }
    }
    printf("1. matrix branch number (exact sweep, input weight <= 2):\n");
    printf("   global minimum = %d (a value of 2 would indicate linear structure)\n", global_min);

    // ---- 2. mod-q reduction DDT, power-of-two XOR input differences ----------
    printf("2. mod-q reduction DDT (XOR in -> additive-out mod q):\n");
    double best_dp = 0.0;
    unsigned best_d = 0;
    for (unsigned k = 0; k < 16; ++k) {
        const uint32_t delta = 1U << k;
        long counts[kQ];
        for (unsigned v = 0; v < kQ; ++v) counts[v] = 0;
        for (uint32_t x = 0; x < 65536U; ++x) {
            const uint32_t u1 = x % 3329U;
            const uint32_t u2 = (x ^ delta) % 3329U;
            ++counts[(u2 + 3329U - u1) % 3329U];
        }
        long best = 0;
        for (unsigned v = 0; v < kQ; ++v) if (counts[v] > best) best = counts[v];
        const double dp = (double)best / 65536.0;
        if (dp > best_dp) { best_dp = dp; best_d = delta; }
        printf("   delta = 2^%-2u (%5u): max count %5ld -> DP %.5f\n", k, delta, best, dp);
    }
    printf("   overall max DP %.5f at delta = %u (uniform baseline %.5f)\n",
           best_dp, best_d, 1.0 / (double)kQ);

    // ---- 3. reduction bit correlations ---------------------------------------
    double max_corr = 0.0;
    int mb = -1, mc = -1;
    for (int b = 0; b < 16; ++b)
        for (int c = 0; c < 12; ++c) {
            long sum = 0;
            for (uint32_t x = 0; x < 65536U; ++x) {
                const int pb = (int)((x >> b) & 1U);
                const int pc = (int)(((x % 3329U) >> c) & 1U);
                sum += (pb ^ pc) ? -1 : 1;
            }
            const double corr = std::abs((double)sum / 65536.0);
            if (corr > max_corr) { max_corr = corr; mb = b; mc = c; }
        }
    printf("3. reduction bit correlations: max |corr| = %.4f (input bit %d -> output bit %d)\n",
           max_corr, mb, mc);

    // ---- 4. standing statistical checks --------------------------------------
    RNG rng(0xC1A4C1A4C1A4C1A4ULL);
    long spike = 0, total = 0;
    const long N = 20000;
    for (long i = 0; i < N; ++i) {
        const uint64_t X[4] = { rng.next(), rng.next(), rng.next(), rng.next() };
        uint64_t Y[4];
        cordic_g(X, (unsigned)(i % 14), Y);
        for (int w = 0; w < 4; ++w)
            for (int j = 0; j < 4; ++j) {
                ++total;
                if (((Y[w] >> (16 * j)) & 0xFFFFULL) == 0xFFFFULL) ++spike;
            }
    }
    printf("4. standing checks:\n");
    printf("   G output lanes == 0xFFFF: %.4f%% (uniform %.4f%%) — clamp spike, erratum E-5\n",
           100.0 * (double)spike / (double)total, 100.0 / 65536.0);

    uint8_t key[64];
    for (int j = 0; j < 64; ++j) key[j] = (uint8_t)rng.next();
    ExpandedKey ek;
    expand_key(key, ek);
    long hist[256] = {0};
    const long NC = 20000;
    for (long i = 0; i < NC; ++i) {
        Tweak t{ { rng.next(), rng.next(), rng.next(), rng.next() } };
        uint8_t pt[64], ct[64];
        for (int j = 0; j < 64; ++j) pt[j] = (uint8_t)rng.next();
        encrypt_block(ek, t, pt, ct);
        for (int j = 0; j < 64; ++j) ++hist[ct[j]];
    }
    double chi2 = 0.0;
    const double expected = (double)NC * 64.0 / 256.0;
    for (int b = 0; b < 256; ++b) {
        const double dd = (double)hist[b] - expected;
        chi2 += dd * dd / expected;
    }
    printf("   ciphertext byte chi-square: %.1f (df = 255, healthy ~ 255 +/- 45)\n", chi2);
    return 0;
}
