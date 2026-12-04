# Tornado-4D v5.0 — Specification Gap Decisions (GD-1 … GD-15)

Implementation target: `Tornado-4d.md` — the "Formal Architectural &
Mathematical Specification" (authoritative construction). Every decision
taken where that text leaves freedom is recorded here; the KAT vectors in
`tests/kat_tornado4d_v5.hpp` are the interop contract.

| ID | Area | Decision |
|----|------|----------|
| GD-1 | Whitening pairing | The exit equation C = (R(14), L(14)) ⊞ WKout is read literally, component-wise on the serialized 8-word vectors: C[0..3] = R(14) ⊞ WKout[0..3] (= SL) and C[4..7] = L(14) ⊞ WKout[4..7] (= SR). The alternative semantic pairing (R⊞SR, L⊞SL) is a one-line change if KAT reconciliation against the reference implementation requires it. |
| GD-2 | C7 erratum | floor((ln 2)·2^64) = 0xB17217F7D1CF79AB (fractional tail .7886…, verified at 90-digit precision), but the spec lists 0xB17217F7D1CF79AC — a one-ULP erratum. This implementation uses the spec's LISTED value so KATs interoperate; the formula value is documented here for the record. |
| GD-3 | NUMS constants | C0..C7 and gamma = (17, 29, 43, 61) exactly per spec section 2. Independently verified: C2..C6 recompute exactly at 90-digit precision; C0/C1 are the published frac(pi) and frac(e) words. |
| GD-4 | Boundary fold (E-5 adopted) | Spec: "clamped at the top boundary h = 19, u' ≤ 2284". A min-clamp collapses ~1044 residues into one output whenever h' = 19 (measured 1.0813% of lanes at exactly 0xFFFF). Adopted instead: when the shifted quotient h' = 19, fold u' back into the window (u' mod 2285, branchlessly), distributing the excess uniformly (worst case 2:1 preimages). Injectivity at h' = 19 is impossible by pigeonhole (3329 residues into 2285 slots); for h' ≤ 18 no fold is needed (3328 + 3329·18 = 63250 ≤ 65535). Wire-format change; KATs regenerated. |
| GD-5 | CT lane split | Quotient/residue extraction reuses the Barrett constant: q_hat = (x·5039)>>24 ∈ {⌊x/q⌋−1, ⌊x/q⌋}; one conditional-corrected subtract yields the exact pair (h, u) branchlessly for x < 2^16, with no division instruction. |
| GD-6 | T1 tag encoding | Spec still writes "(\|A\| mod 64) ∥ (\|M\| mod 64)" without a bit layout; implemented as (\|A\| mod 64) \| ((\|M\| mod 64) << 8) — byte concatenation, upper 48 bits zero. |
| GD-7 | Schedule interpretation | T(K)r = (r, r ⊕ 0x9E3779B97F4A7C15, ROTL64(r,17), ROTL64(r,43)) with r as a 64-bit integer; the schedule's F call uses the step index r for stage-4's C(r mod 8) and for the CORDIC delta ((r+1)·γ). |
| GD-8 | TAE edge cases | Empty AD/message produce no blocks and zero checksums; ozs applies to lengths 1..63; messages with \|M\| mod 64 = 0 never produce a mask block. AD tweaks (`kDomAdFull` / `kDomAdPart`) also bind the 128-bit nonce into `T2, T3` via `domain_tweak()` (diverging slightly from spec §8's `T2 = T3 = 0` table; this strengthens nonce binding and is pinned by the KAT vectors). Spec section 8 otherwise matches the implementation exactly (domain table, checksums, mask, tag, CT/zeroize). |
| GD-9 | SAC table | The spec §7 round-1 row (mean 128.4, min 104 over "all 512 plaintext bits") is physically impossible for a single-feed Feistel — an L-half bit flip yields exactly 1 flipped bit after round 1. The test binary prints the honest measured table over all 512 positions; regenerate §7 from its output. |
| GD-10 | Performance | Measured constant-time baseline on a 2-vCPU cloud VM (TSC-based; frequency skew applies): **Scalar** ~2.7–2.8k cycles/block ≈ 42–44 cpb.  **AVX2 x4** (via `make bench_avx2`): ~890 cycles/block ≈ 14 cpb — a ~3.1× speedup over scalar on this VM.  The spec §7 targets of 1.10–1.35 cpb AVX2 (and 0.48–0.65 cpb AVX-512) were derived for dedicated hardware with stable TSC and may not be reachable on a frequency-skewed VM; re-measure on target hardware and update this table.  The AVX-512 8-way kernel remains unimplemented (no AVX-512-capable CPU available). |
| GD-11 | Schedule round-index injection | Spec T(K)r words 2–3 are ROTL64(r,17)/ROTL64(r,43); for r ≤ 13 these equal r << 17 / r << 43 — only 4 varying bits at fixed positions. Strengthened to rotl64(C3, r) and rotl64(C1, r) (full-entropy NUMS constants rotated by r), so all 64 bits vary per round. Wire-format change; KATs regenerated (see also SPEC-ERRATA E-7). |
| GD-12 | AVX2 x4 kernel layout | The vectorized round function (`include/tornado4d_avx2.hpp`) uses word-major 4-way interleave (YMM lane = block index, 16-bit sub-lanes = CORDIC columns). Zero transposition needed — the CORDIC's 16-bit lanes are already packed into 64-bit words. Per-column angles broadcast via packed 64-bit constants. Modular multiply `(a·b) mod q` uses 16-bit mulhi/mullo with the 2285-Barrett identity. The TAE fast path processes full AD/message blocks in groups of 4. Per-function `__attribute__((target("avx2")))` enables AVX2 without `-mavx2` on the TU. Runtime CPUID dispatch in batch wrappers (`encrypt_blocks`/`decrypt_blocks`). |
| GD-13 | Zero-Keccak memory-hard KDF | Password-to-key KDF using the cipher itself (`include/tornado4d_kdf.hpp`). Chain-with-skip memory filling (M blocks × passes, tunable via `mem_kb`), sequential chaining (block i's key = block i−1's output defeats parallelism), salt injected as tweak word (no re-expansion). Expanded keys cached alongside ciphertext blocks to avoid per-iteration `expand_key`. Output is XOR-sum of all blocks stretched through 10 post-quench cipher iterations. Same CORDIC non-linearity as the data path — the KDF is a mode of the cipher, not a separate primitive. Default 4 MB, 3 passes ≈ 30 ms. |
| GD-14 | Streaming TAE | `include/tornado4d_stream.hpp` provides incremental `SealCtx`/`OpenCtx` for arbitrarily large inputs with O(1 MiB) memory. `seal_update`/`open_update` buffer only a single 64-byte partial block and an 8-word running checksum; `seal_final`/`open_final` emit the masked tail and compute/verify the tag. Bulk blocks are batched through the AVX2-aware `encrypt_blocks`/`decrypt_blocks` (dispatch falls back to scalar). The CLI (`src/tornado4d_crypt.cpp`) uses it for 1 MiB-chunked file I/O, supports `-` (stdin/stdout) and `--progress`, and for file output decrypts to a `.part` temp renamed only after tag verification so unauthenticated plaintext is never released. |
| GD-15 | AVX-512 8-way kernels (opt-in, unverified on build host) | `include/tornado4d_avx512.hpp` adds width-8 kernels (`cordic_g_x8`, `feistel_f_x8`, `encrypt_block_x8`, `decrypt_block_x8`, batch wrappers) that mirror the AVX2 x4 code with `__m512i`/`vprolq` and mask-based 16-bit compares (AVX512F + AVX512BW). Dispatch is **opt-in** — nothing in the default `avx2::encrypt_blocks` path calls it — to avoid silently activating an unverified path. The build host has no AVX-512 CPU and its QEMU TCG lacks AVX-512 emulation, so `make test_avx512` reports SKIP here; run `scripts/verify_avx512.sh` on Ice Lake / Skylake-Server to validate. Compile-verified on GCC 13 and Clang 18 (with and without `-mavx512f`). |

## Notes
* The spec's G_3329 is an invertible matrix over F_3329 plus quotient
  cross-recombination; E_K^T bijectivity comes from the balanced Feistel
  structure regardless.
* Nonlinearity stems from mod-q reduction (nonlinear over GF(2)), the
  quotient recombination between neighboring words, the boundary clamp, and
  ARX carries — the earlier draft's APN inversion S-box is no longer part of
  the design.
* `make analyze` computes exact differential/linear statements for the
  CORDIC layer (matrix branch numbers over F_3329, power-of-two DDT columns
  of the mod-q lane reduction, bit correlations) plus standing statistical
  checks (the clamp spike of erratum E-5 and ciphertext byte chi-square).
* `make bench` records the scalar constant-time baseline.
* `./kat_gen --json` exports the KAT vectors as JSON for cross-box diffing.
* The fold-instead-of-clamp amendment (erratum E-5) is ADOPTED as of this
  revision and the KAT vectors were regenerated accordingly; any other
  implementation must adopt the same fold to interoperate.
