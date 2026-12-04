# Tornado-4d-crypt

Reference C++20 implementation of **Tornado-4D v5.0 (Zero-Keccak)** — a 512-bit
tweakable block cipher (E_K^T) with a self-contained ARX-CORDIC key schedule
and the native **Tornado-4D-TAE** authenticated-encryption mode, per the
formal specification `docs/Tornado-4d-Math.md`.

All decisions taken where the spec leaves freedom are documented in
[docs/SPEC-DECISIONS.md](docs/SPEC-DECISIONS.md) (GD-1 … GD-15), and
all confirmed specification errata / proposed amendments in
[SPEC-ERRATA.md](SPEC-ERRATA.md) (E-1 … E-7).

## Layout
- `include/tornado4d.hpp` — header-only implementation (block cipher + TAE)
- `include/tornado4d_avx2.hpp` — AVX2 vectorized kernels (4-way interleave, CPUID dispatch)
- `include/tornado4d_avx512.hpp` — AVX-512 8-way kernels (opt-in; see GD-15)
- `include/tornado4d_kdf.hpp` — memory-hard key derivation (chain-with-skip, zero-dependency)
- `include/tornado4d_stream.hpp` — incremental (streaming) TAE for arbitrarily large inputs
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
make test_stream    # streaming TAE + KDF tests (scalar fallback, no AVX2)
make sanitize_stream # streaming tests under ASan + UBSan
make test_avx512    # AVX-512 8-way differential tests (SKIP if no AVX-512 CPU)
make bench_avx2     # AVX2 throughput measurement
make crypt          # builds ./tornado4d_crypt (file encrypt/decrypt CLI)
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

## Key Derivation (Zero-Keccak KDF)
For password-to-key conversion, a memory-hard KDF using the cipher itself
(no external dependencies):

```cpp
#include "tornado4d_kdf.hpp"

uint8_t salt[16];    // random per-user, store alongside ciphertext
uint8_t key[64];     // output: 512-bit key for expand_key()

// Derive: 4 MB memory, 3 passes (~30 ms on a modern CPU)
tornado4d::v5::kdf::derive(4096, 3,
    (uint8_t*)"my password", 11, salt, key);

// Then use normally
tornado4d::v5::expand_key(key, ek);
tornado4d::v5::encrypt_block(ek, tweak, pt, ct);
```

The KDF is tunable via `mem_kb` (memory in KB) and `passes` (sequential
passes).  Recommended: 1024–16384 KB, 3 passes.  See GD-13 for
the architectural decision.

## File encryption (CLI)
```sh
make crypt                       # builds ./tornado4d_crypt
./tornado4d_crypt keygen key.bin # 512-bit key, mode 0600

# Key-file mode
./tornado4d_crypt encrypt key.bin document.pdf document.enc
./tornado4d_crypt decrypt key.bin document.enc document.pdf

# Password mode (memory-hard KDF, tunable)
./tornado4d_crypt encrypt --pass-stdin --mem 4096 --passes 3 doc.pdf doc.enc
./tornado4d_crypt decrypt --pass-stdin doc.enc doc.pdf

# Streaming: bounded memory, works on files larger than RAM
cat huge.iso | ./tornado4d_crypt encrypt key.bin - - --progress > huge.enc

# Inspect a ciphertext's header without decrypting
./tornado4d_crypt info document.enc
```
Files are `[48-byte authenticated header][ciphertext][32-byte tag]`; the
header binds the salt/nonce/KDF parameters as authenticated data.  Overhead is
exactly 80 bytes regardless of size.  Decryption verifies the tag before
releasing any plaintext (a temp `.part` file is renamed only on success).

## Streaming API
For embedding, `include/tornado4d_stream.hpp` provides incremental AEAD with
O(1 MiB) memory (see GD-14):
```cpp
#include "tornado4d_stream.hpp"
tornado4d::v5::stream::SealCtx c;
tornado4d::v5::stream::seal_init(c, ek, nonce);
tornado4d::v5::stream::seal_aad(c, ad, ad_len);
while (more) n = tornado4d::v5::stream::seal_update(c, in, len, out);
size_t tail = tornado4d::v5::stream::seal_final(c, out_tail, sizeof(out_tail), tag);
```

## KAT regeneration
`make` regenerates `tests/kat_tornado4d_v5.hpp` automatically whenever the
generator or the header is newer. Any two conforming implementations must
produce identical KAT output; `kat_gen --json` is the interop diff format.

## Status
Constant-time scalar reference. AVX2 vectorized kernels (4-way interleave)
added 2026-12-04 in `include/tornado4d_avx2.hpp` — see GD-12, E-6.
AVX-512 8-way kernels in `include/tornado4d_avx512.hpp` (opt-in; unverified
on the build host — validate on AVX-512 hardware) — see GD-15.
A formal differential/linear security argument beyond the exact CORDIC-layer
analysis remains future work.
The fold-instead-of-clamp amendment (erratum E-5) has been ADOPTED
(see SPEC-ERRATA E-5 and docs/SPEC-DECISIONS GD-4).
