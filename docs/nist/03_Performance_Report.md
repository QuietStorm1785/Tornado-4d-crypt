# Tornado-4D v5.0 (Zero-Keccak) & Tornado-4D-TAE — Performance Report

**Document ID:** `03_Performance_Report.md`
**Date:** December 4, 2026
**Author:** Angel G. Ocasio

---

## 1. Benchmark Environment

The measurements below were collected on the development build host (`src/bench.cpp` via `make bench` and `make bench_avx2`).

| Property | Value |
|---|---|
| **CPU** | AMD EPYC 7763 64-Core Processor (2 vCPU cloud VM, Hyper-V) |
| **OS / Kernel** | Linux x86_64 |
| **Compiler** | `g++ (Ubuntu 13.3.0-6ubuntu2~24.04.1) 13.3.0` |
| **Flags (Scalar)** | `-std=c++20 -O2 -Wall -Wextra -Wpedantic` |
| **Flags (AVX2)** | `-mavx2 -std=c++20 -O2 -Wall -Wextra -Wpedantic` |
| **Timer** | `__rdtsc()` over $100{,}000$ blocks (6.4 MB per run, 3 runs) |

> **Virtualization Note (GD-10):** Because these runs were executed on a 2-vCPU virtualized host with hypervisor frequency scaling, absolute cycle counts include VM/TSC skew. Dedicated bare-metal measurements with pinned CPU frequency should be substituted prior to final NIST Round-1 hardware comparisons.

---

## 2. Measured Throughput ($E_K^T$, 64-Byte Block)

| Implementation | Run 0 (cpb) | Run 1 (cpb) | Run 2 (cpb) | Best Measured | Notes |
|---|---|---|---|---|---|
| **Scalar (`ref`)** | 43.8 cpb (2,802 cy/blk) | 43.4 cpb (2,777 cy/blk) | 42.2 cpb (2,703 cy/blk) | **42.2 cpb** | Constant-time, portable C++20 |
| **AVX2 4-way (`avx2`)** | 15.4 cpb (989 cy/blk) | 16.2 cpb (1,040 cy/blk) | 23.2 cpb (1,483 cy/blk) | **15.4 cpb** | 4-way word-major interleave; ~2.4×–2.8× speedup over scalar |
| **AVX-512 8-way (`avx512`)** | *Pending HW* | *Pending HW* | *Pending HW* | *Unverified* | Opt-in in `include/tornado4d_avx512.hpp`; requires Ice Lake / Skylake-Server (`scripts/verify_avx512.sh`) |

---

## 3. Memory & State Footprint

| Structure / Buffer | Size (Bytes) | Notes |
|---|---|---|
| `ExpandedKey` | 640 B | $WK_{\text{in}}$ (64 B) + 14 round keys (448 B) + $WK_{\text{out}}$ (64 B) + alignment/metadata |
| `Tweak` | 32 B | $4 \times 64$-bit words |
| One-shot TAE Stack | $< 1$ KiB | Constant-size stack frame; zero dynamic heap allocation |
| Streaming TAE (`SealCtx` / `OpenCtx`) | $< 1$ KiB context | $O(1\text{ MiB})$ I/O buffer in CLI (`src/tornado4d_crypt.cpp`) |
| Key Derivation (`tornado4d_kdf.hpp`) | Tunable (`mem_kb`) | Optional auxiliary mode; default 4 MiB, 3 passes (~30 ms) |
