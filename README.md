# Tornado-4d-crypt

Reference C++20 implementation of **Tornado-4D v5.0 (Zero-Keccak)** — a 512-bit
tweakable block cipher (E_K^T) with a self-contained ARX-CORDIC key schedule
and the native **Tornado-4D-TAE** authenticated-encryption mode, per the
formal specification `docs/Tornado-4d-Math.md`.

All decisions taken where the spec leaves freedom are documented in
[docs/SPEC-DECISIONS.md](docs/SPEC-DECISIONS.md) (GD-1 … GD-12), and
all confirmed specification errata / proposed amendments in
[SPEC-ERRATA.md](SPEC-ERRATA.md) (E-1 … E-7).

## Layout
- `include/tornado4d.hpp` — header-only implementation (block cipher + TAE)
- `include/tornado4d_avx2.hpp` — AVX2 vectorized kernels (4-way interleave, CPUID dispatch)
- `docs/` — the formal specification, the original v5.0 draft, and GD decisions
- `src/kat_gen.cpp` — deterministic KAT generator (`--json` exports JSON)
- `src/bench.cpp` — scalar + AVX2 throughput measurement (TSC-based, `make bench_avx2`)
- `tests/kat_tornado4d_v5.hpp` — generated KAT vectors (do not edit by hand)
- `tests/test_tornado4d.cpp` — self-tests + SAC/avalanche suite
- `tests/test_tornado4d_avx2.cpp` — AVX2 kernel self-tests
- `src/analyze_cordic.cpp` — exact differential/linear analysis of the CORDIC layer
- `docs/Tornado-4d-Security-Proof.md` — formal security analysis (differential, linear, algebraic, TAE)

## Build & test
```sh
make            # generates KAT vectors, builds and runs the full test suite
make test       # same (default)
make sanitize   # same suite under ASan + UBSan
make bench      # scalar constant-time throughput (TSC-based)
make test_avx2  # AVX2 kernel self-tests (requires AVX2-capable CPU)
make sanitize_avx2  # AVX2 tests under ASan + UBSan
make bench_avx2     # AVX2 throughput measurement
make analyze    # exact matrix branch numbers, reduction DDT/bit correlations,
                # plus standing statistical checks (~up to a minute)
./kat_gen --json   # KAT vectors as JSON, for cross-box diffing
```

## Usage
```cpp
#include "tornado4d.hpp"

uint8_t key[64], nonce[16], tag[32];
// ... fill key (512-bit) and nonce (128-bit, unique per message) ...
uint8_t ad[64], pt[200], ct[200];

tornado4d::v5::tae_seal(key, nonce, ad, ad_len, pt, 200, ct, tag);
bool ok = tornado4d::v5::tae_open(key, nonce, ad, ad_len, ct, 200, tag, pt);
```
Wire format: `ciphertext || tag`. For hot paths, expand the key once with
`tornado4d::v5::expand_key` and pass the `ExpandedKey` to `encrypt_block`,
`decrypt_block`, `tae_seal`, `tae_open`.

## KAT regeneration
`make` regenerates `tests/kat_tornado4d_v5.hpp` automatically whenever the
generator or the header is newer. Any two conforming implementations must
produce identical KAT output; `kat_gen --json` is the interop diff format.

## Status
Constant-time scalar reference. AVX2 vectorized kernels (4-way interleave)
added 2026-12-04 in `include/tornado4d_avx2.hpp` — see GD-12, E-6.
A formal differential/linear security argument beyond the exact CORDIC-layer
analysis remains future work.
The fold-instead-of-clamp amendment (erratum E-5) has been ADOPTED
(see SPEC-ERRATA E-5 and docs/SPEC-DECISIONS GD-4).
