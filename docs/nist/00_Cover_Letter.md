# Submission Cover Letter — Tornado-4D v5.0 (Zero-Keccak) & Tornado-4D-TAE

**Date:** December 4, 2026
**To:** National Institute of Standards and Technology (NIST)
**Subject:** Submission of Tornado-4D v5.0 (Zero-Keccak) & Tornado-4D-TAE

---

## 1. Submitter Information

| Field | Details |
|---|---|
| **Algorithm Name** | Tornado-4D v5.0 (Zero-Keccak) & Tornado-4D-TAE |
| **Primitive Category** | 512-bit Tweakable Block Cipher ($E_K^T$) & Single-Pass Authenticated Encryption with Associated Data (AEAD) |
| **Principal Submitter** | Angel G. Ocasio |
| **Contact Information** | *[Add email address / institutional affiliation / postal address before final submission]* |
| **Auxiliary Submitters** | None |
| **Algorithm Designers** | Angel G. Ocasio |

---

## 2. Executive Summary

We submit **Tornado-4D v5.0 (Zero-Keccak)** and its native authenticated encryption mode **Tornado-4D-TAE** for evaluation. Tornado-4D v5.0 is a 14-round, 512-bit tweakable balanced Feistel block cipher with a 512-bit master key and a 256-bit tweak. Its round function combines 64-bit ARX butterfly mixing ($\mathbb{Z}_{2^{64}}$) with a 4-dimensional modular CORDIC / Givens rotation layer over $\mathbb{F}_{3329}$ ($q = 3329 = 2^8 \cdot 13 + 1$).

Key properties of the submission:
* **Zero External Dependencies (Zero-Keccak):** Eliminates SHAKE-256, GHASH, and Poly1305. The cipher, key schedule, AEAD mode, and optional memory-hard KDF are all built from the same self-contained ARX-CORDIC core.
* **Dual-Algebra Security:** Operating across the non-commuting structures $\mathbb{Z}_{2^{64}}$ and $\mathbb{F}_{3329}$ defeats pure-ARX differential/linear trails and pure-algebraic Gröbner basis attacks.
* **Security Targets:** Claims **256-bit classical** and **128-bit post-quantum** security against key recovery, forgery, and distinguishing attacks in the nonce-respecting model, with 256-bit authentication tags ($\tau$) and a $4.6\times$ round margin over 3-round SAC saturation.
* **Constant-Time by Design:** Branchless Barrett reduction ($\mu = 5039$), branchless boundary folding, and constant-time tag verification with mandatory zeroization on authentication failure.
* **SIMD-Friendly:** Native 16-bit sub-lane packing enables zero-transposition 4-way AVX2 and 8-way AVX-512 parallelization.

---

## 3. Package Contents

```text
tornado4d-v5-nist/
├── 00_Cover_Letter.md                    (this document)
├── 04_IP_Statement.md                    (patent & licensing disclosures)
├── LICENSE                               (MIT License)
├── Supporting_Documentation/
│   ├── 01_Algorithm_Specification.md     (formal mathematical & mode spec)
│   ├── 02_Security_Analysis.md           (differential, linear, algebraic, TAE, PQ proofs)
│   └── 03_Performance_Report.md          (benchmarks, memory & binary footprint)
├── Implementations/
│   └── crypto_aead/tornado4dtaev5/
│       ├── ref/                          (portable C++20 reference + NIST api.h wrapper)
│       ├── avx2/                         (4-way AVX2 SIMD + NIST api.h wrapper)
│       └── avx512/                       (8-way AVX-512 SIMD; opt-in, pending HW verification)
└── KAT/
    ├── LWC_AEAD_KAT_512_128.txt          (NIST-format AEAD Known Answer Tests)
    └── kat_tornado4d_v5.json             (machine-readable raw + TAE KAT vectors)
```

---

## 4. Statement of Compliance

The reference and AVX2 implementations have been verified against all Known Answer Tests, AddressSanitizer/UndefinedBehaviorSanitizer checks, tamper-rejection tests, and zeroize-on-failure checks. An independent C/C++ test harness can build and verify the `Implementations/crypto_aead/tornado4dtaev5/` directories standalone using standard `g++` or `clang++` (`-std=c++20`).

Respectfully submitted,

**Angel G. Ocasio**
Principal Submitter, Tornado-4D v5.0
