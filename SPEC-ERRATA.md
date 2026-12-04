## E-6. §7 performance figures are unvalidated (partially resolved)
The 1.10–1.35 cpb (4-way AVX2) and 0.48–0.65 cpb (8-way AVX-512) figures have
no backing kernel in this repository. Measured scalar constant-time baseline:
run `make bench`. Re-derive the §7 table from real vectorized kernels.

**Resolution (2026-12-04):** The AVX2 4-way kernels are now implemented in
`include/tornado4d_avx2.hpp` and validated against the scalar reference (exhaustive
Barrett/split checks plus 200+ random encrypt/decrypt trials). Measured throughput
figures should be collected on the target hardware via `make bench_avx2` and
recorded in GD-10.

**Update (2026-12-04):** The AVX-512 8-way kernels are now implemented in
`include/tornado4d_avx512.hpp` (opt-in dispatch; see GD-15). They compile cleanly
on GCC 13 and Clang 18 but are **unverified on the build host**, which has no
AVX-512 CPU and whose QEMU TCG lacks AVX-512 emulation — `make test_avx512`
reports SKIP there. Validate with `scripts/verify_avx512.sh` on Ice Lake /
Skylake-Server before trusting the §7 AVX-512 column.