# Tornado-4D v5.0 (Zero-Keccak) & Tornado-4D-TAE — Security Analysis & NIST Compliance

**Document ID:** `02_Security_Analysis.md`
**Target Specification:** `01_Algorithm_Specification.md`
**Date:** December 4, 2026
**Author:** Angel G. Ocasio

---

## 1. NIST Security Target & Compliance Matrix

| Requirement / Target | Tornado-4D v5.0 / TAE Claim | Mechanism / Evidence |
|---|---|---|
| **Classical Key Security** | 256-bit (exceeds 128-bit / 256-bit NIST targets) | 512-bit master key; 14-round ARX-CORDIC Feistel; differential bound $< 2^{-256}$ |
| **Post-Quantum Security** | 128-bit symmetric (Grover-resistant) | 512-bit key ($2^{256}$ Grover cost); 256-bit tag ($2^{128}$ quantum collision/forgery cost) |
| **AEAD Confidentiality** | IND-CPA (nonce-respecting) | Rate-1.0 TAE mode with unique 128-bit nonce + domain-separated 256-bit tweaks |
| **AEAD Integrity** | INT-CTXT ($2^{-256}$ forgery bound) | 256-bit tag, constant-time compare, zeroize-on-failure (`secure_zero`) |
| **Side-Channel Resistance** | Constant-time software execution | Branchless Barrett reduction ($\mu = 5039$), branchless boundary fold, no secret-dependent table lookups |
| **Related-Key / Slide** | Resistant | Self-iterative 14-round key schedule with per-round `ROTL64(C3, r)` and `ROTL64(C1, r)` injection |

---

## 2. Cryptanalytic Summary

Full mathematical proofs are maintained in `docs/Tornado-4d-Security-Proof.md` and computationally verified by `src/analyze_cordic.cpp` (`make analyze`).

### 2.1 Differential Cryptanalysis
* **CORDIC Layer ($\mathcal{G}_{3329}$):** The $4 \times 4$ matrix $M_{r,j} \in \mathrm{GL}_4(\mathbb{F}_{3329})$ achieves **exact branch number $\mathcal{B}(M_{r,j}) = 4$** (optimal for $4 \times 4$ over $\mathbb{F}_{3329}$) across all 56 $(r, j)$ pairs, verified by exhaustive enumeration over all weight-1 and weight-2 inputs.
* **Boundary Fold (GD-4 / E-5):** When shifted quotient $h' = 19$ (~1.08% of lanes), folding $u' \ge 2285$ via $u'' = u' - 2285$ eliminates the `0xFFFF` clamp spike (which previously collapsed 1,044 residues into one output) and restricts preimage multiplicity to at most $2:1$ on $h' = 19$ lanes, while $h' \le 18$ remains strictly injective.
* **14-Round Bound:** Any differential trail activates at least 7 CORDIC layers ($\le q^{-3} \approx 2^{-34.2}$ per active column) plus ARX carry probabilities ($\le 2^{-8}$ per round), yielding a 14-round differential probability $< 2^{-256}$.

### 2.2 Linear & Algebraic Cryptanalysis
* **Linear Bias:** 14 rounds accumulate 112 ARX additions ($2^{-112}$) plus 56 post-CORDIC additions ($2^{-56}$), bounding any linear approximation bias well below $2^{-128}$.
* **Dual-Algebra Resistance:** Mixing $\mathbb{Z}_{2^{64}}$ arithmetic with $\mathbb{F}_{3329}$ Givens rotations via non-homomorphic $\bmod 3329$ reduction and cross-word quotient recombination prevents low-degree polynomial representation over either $\mathrm{GF}(2)$ or $\mathbb{F}_{3329}$ (resisting Gröbner basis and interpolation attacks).
* **Invariant Subspaces:** All $\gamma_j \in \{17, 29, 43, 61\}$ are non-zero mod 3329 and $\det(M_{r,j}) \neq 0$ for all $(r, j)$, ruling out non-trivial invariant subspaces over $\mathbb{F}_{3329}^4$.

### 2.3 TAE Mode Security
* **Nonce-Respecting Privacy:** $\mathbf{Adv}_{\mathrm{TAE}}^{\mathrm{ind-cpa}}(A) \le \mathbf{Adv}_{E_K^T}^{\mathrm{tPRP}}(q) + \frac{q(q-1)}{2^{256}}$.
* **Ciphertext Integrity:** $\mathbf{Adv}_{\mathrm{TAE}}^{\mathrm{int-ctxt}}(A) \le \mathbf{Adv}_{E_K^T}^{\mathrm{tPRP}}(q+1) + \frac{v}{2^{256}}$.
* **Domain Separation:** $T_0$ strictly partitions full AD (`0x01`), partial AD (`0x02`), full message (`0x10`), partial mask (`0x20`), and tag (`0x80`), with $(N_0, N_1)$ bound into $(T_2, T_3)$ in all phases (GD-8).
