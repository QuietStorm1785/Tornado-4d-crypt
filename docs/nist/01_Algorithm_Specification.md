# Tornado-4D v5.0 (Zero-Keccak) & Tornado-4D-TAE — Formal Algorithm Specification

**Document ID:** `01_Algorithm_Specification.md`
**Version:** v5.0 (NIST Submission Package — Unified with GD-1..GD-15 & Errata E-1..E-7)
**Date:** December 4, 2026
**Author:** Angel G. Ocasio

---

## 1. Overview & Cryptographic Parameters

**Tornado-4D v5.0 (Zero-Keccak)** is a 512-bit tweakable balanced Feistel block cipher ($E_K^T$) operating over the direct product ring $(\mathbb{Z}_{2^{64}})^8 \times (\mathbb{Z}_{3329})^{16}$. **Tornado-4D-TAE** is its native rate-1.0 single-pass Authenticated Encryption with Associated Data (AEAD) mode.

The design operates simultaneously across two non-commuting algebraic structures to prevent pure-ARX differential/linear trails and pure-algebraic Gröbner basis attacks:
* **64-Bit Machine Word Ring ($\mathcal{R}_{64} = \mathbb{Z}_{2^{64}}$):** Supports modular addition $a \boxplus b = (a + b) \bmod 2^{64}$, modular subtraction $a \boxminus b = (a - b) \bmod 2^{64}$, bitwise XOR ($a \oplus b$), and cyclic left rotation $\mathrm{ROTL}_{64}(x, r) = ((x \ll r) \lor (x \gg (64 - r))) \bmod 2^{64}$.
* **Prime Modular Field ($\mathbb{F}_q = \mathbb{Z}_{3329}$, $q = 3329 = 2^8 \cdot 13 + 1$):** 16-bit prime modulus fitting inside unsigned 16-bit lanes while leaving headroom ($3329 < 2^{12}$) for overflow-free SIMD sums prior to Barrett reduction.

### 1.1 Parameter Summary

| Parameter | Algebraic Space / Value | Notes |
|---|---|---|
| Block Size | 512 bits ($\mathcal{R}_{64}^8$) | Partitioned into $L = (L_0, L_1, L_2, L_3)$ and $R = (R_0, R_1, R_2, R_3) \in \mathcal{R}_{64}^4$ |
| Master Key $K$ | 512 bits ($\mathcal{R}_{64}^8$) | $(K_0, \dots, K_7) \in \mathcal{R}_{64}^8$ |
| Tweak $T$ | 256 bits ($\mathcal{R}_{64}^4$) | $(T_0, T_1, T_2, T_3)$: Domain/Flags, Counter/Length, Nonce0, Nonce1 |
| Round Count | 14 rounds ($r = 0 \dots 13$) | $4.6\times$ structural safety margin over 3-round SAC saturation |
| AEAD Nonce $N$ | 128 bits ($\mathcal{R}_{64}^2$) | $(N_0, N_1)$, unique per message under a given key |
| AEAD Tag $\tau$ | 256 bits ($\mathcal{R}_{64}^4$) | Single-pass Tornado-4D-TAE mode |
| Byte Ordering | Little-Endian | All 64-bit words and 16-bit sub-lanes are serialized little-endian |
| External Dependencies | None (Zero-Keccak) | Eliminates SHAKE-256, GHASH, and Poly1305 |

---

## 2. Nothing-Up-My-Sleeve (NUMS) Constants

Tornado-4D v5.0 defines a fixed 8-word 64-bit constant vector $C \in \mathcal{R}_{64}^8$ derived from fractional parts of mathematical irrationals, and a 4D CORDIC multiplier vector $\gamma \in \mathbb{F}_{3329}^4$:

| Constant | Mathematical Origin | Hexadecimal Value (64-bit) |
|---|---|---|
| $C_0$ | $\lfloor (\pi - 3) \cdot 2^{64} \rfloor$ | `0x243F6A8885A308D3` |
| $C_1$ | $\lfloor (e - 2) \cdot 2^{64} \rfloor$ | `0xB7E151628AED2A6A` |
| $C_2$ | $\lfloor (\sqrt{2} - 1) \cdot 2^{64} \rfloor$ | `0x6A09E667F3BCC908` |
| $C_3$ | $\lfloor (\varphi - 1) \cdot 2^{64} \rfloor$ | `0x9E3779B97F4A7C15` |
| $C_4$ | $\lfloor (\sqrt{3} - 1) \cdot 2^{64} \rfloor$ | `0xBB67AE8584CAA73B` |
| $C_5$ | $\lfloor (\sqrt{5} - 2) \cdot 2^{64} \rfloor$ | `0x3C6EF372FE94F82B` |
| $C_6$ | $\lfloor (\sqrt{7} - 2) \cdot 2^{64} \rfloor$ | `0xA54FF53A5F1D36F1` |
| $C_7$ | Fixed spec constant ($\lfloor (\ln 2) \cdot 2^{64} \rfloor + 1$ ULP) | `0xB17217F7D1CF79AC` |

*Note on $C_7$ (GD-2):* The exact 90-digit truncation of $\lfloor (\ln 2) \cdot 2^{64} \rfloor$ is `0xB17217F7D1CF79AB`. The value `0xB17217F7D1CF79AC` is fixed normatively in v5.0 for interoperability with all published KAT vectors.

**4D CORDIC Angle / Multiplier Vector ($\gamma \in \mathbb{F}_{3329}^4$):**
$$\gamma = (\gamma_0, \gamma_1, \gamma_2, \gamma_3) = (17, 29, 43, 61) \pmod{3329}$$
(First four primes $> 13$ coprime to $q = 3329$.)

---

## 3. The 4-Dimensional Modular CORDIC Operator ($\mathcal{G}_{3329}$)

For round $r \in \{0, \dots, 13\}$, $\mathcal{G}_{3329} : \mathcal{R}_{64}^4 \times \{0, \dots, 13\} \to \mathcal{R}_{64}^4$ maps a 256-bit vector $X = (X_0, X_1, X_2, X_3) \in \mathcal{R}_{64}^4$ into sixteen 16-bit sub-lanes, executes a coupled 4D Givens/CORDIC rotation over $\mathbb{F}_{3329}$, and re-packs the output into $\mathcal{R}_{64}^4$.

### 3.1 Lane Decomposition & Quotient Preservation
Each 64-bit word $X_i$ ($i \in \{0, 1, 2, 3\}$) is split into four 16-bit unsigned lanes $x_{i,j} \in [0, 65535]$ ($j \in \{0, 1, 2, 3\}$) such that:
$$X_i = \sum_{j=0}^{3} x_{i,j} \cdot 2^{16j}$$
Each lane decomposes via Euclidean division by $q = 3329$ into:
$$u_{i,j} = x_{i,j} \bmod 3329 \in \mathbb{F}_{3329}, \qquad h_{i,j} = \lfloor x_{i,j} / 3329 \rfloor \in \{0, 1, \dots, 19\}$$
forming four column vectors $u_j = (u_{0,j}, u_{1,j}, u_{2,j}, u_{3,j})^T \in \mathbb{F}_{3329}^4$.

### 3.2 4D Coupled CORDIC Matrix Transformation
For sub-lane $j \in \{0, 1, 2, 3\}$ and round index $r$, define round step $\delta_{r,j} = ((r + 1) \cdot \gamma_j) \bmod 3329$ and apply the $4 \times 4$ invertible matrix $M_{r,j} \in \mathrm{GL}_4(\mathbb{F}_{3329})$:
$$M_{r,j} =
\begin{pmatrix}
1 & -\delta_{r,j} & 0 & 0 \\
\delta_{r,j} & 1 & 0 & 0 \\
0 & 0 & 1 & -\delta_{r,j} \\
0 & 0 & \delta_{r,j} & 1
\end{pmatrix}
\cdot
\begin{pmatrix}
1 & 0 & -\gamma_j & 0 \\
0 & 1 & 0 & -\gamma_j \\
\gamma_j & 0 & 1 & 0 \\
0 & \gamma_j & 0 & 1
\end{pmatrix}
\pmod{3329}$$

Explicitly, $u'_j = M_{r,j} u_j \pmod{3329}$ is computed in two stages:
1. **Stage 1 (Intra-Pair Givens):**
   $$v_{0,j} = (u_{0,j} - \delta_{r,j} \cdot u_{1,j}) \bmod 3329, \quad v_{1,j} = (\delta_{r,j} \cdot u_{0,j} + u_{1,j}) \bmod 3329$$
   $$v_{2,j} = (u_{2,j} - \delta_{r,j} \cdot u_{3,j}) \bmod 3329, \quad v_{3,j} = (\delta_{r,j} \cdot u_{2,j} + u_{3,j}) \bmod 3329$$

### 3.3 Quotient Recombination & Boundary Fold (GD-4 / E-5)
Rotated residues $u'_{i,j}$ recombine with cyclically shifted quotients $h' = h_{(i+1) \bmod 4, j} \in \{0, \dots, 19\}$. Because $3329 \cdot 19 = 63251$ and $65535 - 63251 = 2284$, when $h' = 19$ the residue must satisfy $u''_{i,j} \le 2284$ to remain within $[0, 65535]$.

Rather than clamping (which would collapse 1,044 residues to `0xFFFF`), when $h' = 19$ and $u'_{i,j} \ge 2285$, $u'_{i,j}$ is folded branchlessly:
$$u''_{i,j} = \begin{cases} u'_{i,j} - 2285 & \text{if } h' = 19 \text{ and } u'_{i,j} \ge 2285 \\ u'_{i,j} & \text{otherwise} \end{cases}$$
For $h' \le 18$, $u''_{i,j} = u'_{i,j}$ (since $3328 + 3329 \cdot 18 = 63250 \le 65535$). The re-packed output word is:
$$x'_{i,j} = u''_{i,j} + 3329 \cdot h_{(i+1) \bmod 4, j}, \qquad Y_i = \sum_{j=0}^{3} x'_{i,j} \cdot 2^{16j} \in \mathcal{R}_{64}$$

---

## 4. Round Function $F(R, RK_r, RT_r)$

For round index $r \in \{0, 1, \dots, 13\}$, the round function $F : \mathcal{R}_{64}^4 \times \mathcal{R}_{64}^4 \times \mathcal{R}_{64}^4 \to \mathcal{R}_{64}^4$ executes four sequential stages:

1. **Subkey & Tweak Injection:**
   $$W_i = (R_i \boxplus RK_{r,i}) \oplus RT_{r,i} \quad \text{for } i \in \{0, 1, 2, 3\}$$
2. **4D ARX Quarter-Round Mixing:** Two interleaved 64-bit ARX butterfly passes using rotation vectors $\rho_A = (13, 19, 29, 37)$ and $\rho_B = (7, 23, 41, 53)$:
   * *Pass 1:*
     $$W_0 \leftarrow W_0 \boxplus W_1, \quad W_3 \leftarrow \mathrm{ROTL}_{64}(W_3 \oplus W_0, 13)$$
     $$W_2 \leftarrow W_2 \boxplus W_3, \quad W_1 \leftarrow \mathrm{ROTL}_{64}(W_1 \oplus W_2, 19)$$
     $$W_0 \leftarrow W_0 \boxplus W_1, \quad W_3 \leftarrow \mathrm{ROTL}_{64}(W_3 \oplus W_0, 29)$$
     $$W_2 \leftarrow W_2 \boxplus W_3, \quad W_1 \leftarrow \mathrm{ROTL}_{64}(W_1 \oplus W_2, 37)$$
   * *Pass 2 (Cross-Diagonal):*
     $$W_0 \leftarrow W_0 \boxplus W_2, \quad W_1 \leftarrow \mathrm{ROTL}_{64}(W_1 \oplus W_0, 7)$$
     $$W_2 \leftarrow W_2 \boxplus W_3, \quad W_3 \leftarrow \mathrm{ROTL}_{64}(W_3 \oplus W_2, 23)$$
     $$W_0 \leftarrow W_0 \boxplus W_3, \quad W_2 \leftarrow \mathrm{ROTL}_{64}(W_2 \oplus W_0, 41)$$
     $$W_1 \leftarrow W_1 \boxplus W_2, \quad W_3 \leftarrow \mathrm{ROTL}_{64}(W_3 \oplus W_1, 53)$$
3. **4D Modular CORDIC Non-Linear Layer:**
   $$Z = \mathcal{G}_{3329}(W, r)$$
4. **Post-CORDIC ARX & Word Permutation:**
   $$F_i = \mathrm{ROTL}_{64}(Z_{(i+1) \bmod 4} \boxplus C_{r \bmod 8}, 17) \oplus Z_{(i+2) \bmod 4} \quad \text{for } i \in \{0, 1, 2, 3\}$$

---

## 5. Key Schedule & Tweak Schedule

### 5.1 Self-Iterative ARX-CORDIC Key Schedule (GD-7, GD-11 / E-7)
Given master key $K = (K_0, \dots, K_7) \in \mathcal{R}_{64}^8$, initialize the 8-word key state:
$$S^{(K)}_i = K_i \oplus C_i \quad \text{for } i \in \{0, \dots, 7\}$$
* **Input Whitening Key:** $WK_{\text{in}} = (S^{(K)}_0, \dots, S^{(K)}_7)$.
* **Round Subkey Derivation ($r = 0 \dots 13$):** Partition $S^{(K)}$ into $S_L^{(K)} = (S^{(K)}_0 \dots S^{(K)}_3)$ and $S_R^{(K)} = (S^{(K)}_4 \dots S^{(K)}_7)$. Define the round-index tweak:
  $$T^{(K)}_r = \left(r,\; r \oplus C_3,\; \mathrm{ROTL}_{64}(C_3, r),\; \mathrm{ROTL}_{64}(C_1, r)\right)$$
  Compute:
  $$S_{\text{next}} = S_L^{(K)} \oplus F\!\left(S_R^{(K)},\; (C_{r \bmod 8}, C_{(r+1) \bmod 8}, C_{(r+2) \bmod 8}, C_{(r+3) \bmod 8}),\; T^{(K)}_r\right)$$
  Update $S_L^{(K)} \leftarrow S_R^{(K)}$, $S_R^{(K)} \leftarrow S_{\text{next}}$, and emit $RK_r = S_R^{(K)}$.
* **Output Whitening Key:** After $r = 13$, set $WK_{\text{out}} = (S_L^{(K)}, S_R^{(K)})$.

### 5.2 Tweak Schedule with Parity Word
Given $T = (T_0, T_1, T_2, T_3) \in \mathcal{R}_{64}^4$, compute the parity word:
$$T_4 = T_0 \oplus T_1 \oplus T_2 \oplus T_3 \oplus C_3$$
For round $r \in \{0, \dots, 13\}$, the round tweak is:
$$RT_r = \left(T_{r \bmod 5},\; T_{(r+1) \bmod 5} \boxplus r,\; T_{(r+2) \bmod 5},\; T_{(r+3) \bmod 5} \boxplus C_{r \bmod 8}\right)$$

---

## 6. Full Encryption & Decryption Equations (GD-1)

Let $P = (L^{(0)}_{\text{raw}}, R^{(0)}_{\text{raw}}) \in \mathcal{R}_{64}^8$ be the 512-bit plaintext.

| Phase | Encryption $E_K^T(P)$ | Decryption $D_K^T(C)$ |
|---|---|---|
| **Whitening Entry** | $(L^{(0)}, R^{(0)}) = P \boxplus WK_{\text{in}}$ | $(R^{(14)}, L^{(14)}) = C \boxminus WK_{\text{out}}$ |
| **14 Feistel Rounds** | For $r = 0 \dots 13$:<br>$L^{(r+1)} = R^{(r)}$<br>$R^{(r+1)} = L^{(r)} \oplus F(R^{(r)}, RK_r, RT_r)$ | For $r = 13$ down to $0$:<br>$R^{(r)} = L^{(r+1)}$<br>$L^{(r)} = R^{(r+1)} \oplus F(L^{(r+1)}, RK_r, RT_r)$ |
| **Whitening Exit** | $C = (R^{(14)}, L^{(14)}) \boxplus WK_{\text{out}}$ | $P = (L^{(0)}, R^{(0)}) \boxminus WK_{\text{in}}$ |

Explicitly, $C[0..3] = R^{(14)} \boxplus WK_{\text{out}}[0..3]$ and $C[4..7] = L^{(14)} \boxplus WK_{\text{out}}[4..7]$.

2. **Stage 2 (Cross-Plane Givens):**
   $$u'_{0,j} = (v_{0,j} - \gamma_j \cdot v_{2,j}) \bmod 3329, \quad u'_{2,j} = (\gamma_j \cdot v_{0,j} + v_{2,j}) \bmod 3329$$
   $$u'_{1,j} = (v_{1,j} - \gamma_j \cdot v_{3,j}) \bmod 3329, \quad u'_{3,j} = (\gamma_j \cdot v_{1,j} + v_{3,j}) \bmod 3329$$


---

## 7. Constant-Time Arithmetic & Empirical Diffusion

### 7.1 Branchless 16-Bit Barrett Reduction
Any intermediate unsigned value $x \in [0, 2^{24}-1]$ reduces modulo $q = 3329$ using multiplier $\mu = \lfloor 2^{24} / 3329 \rfloor = 5039$:
1. $\hat{q} = (x \cdot 5039) \gg 24$
2. $r_0 = x - \hat{q} \cdot 3329$
3. $r = \min(r_0,\; (r_0 - 3329) \bmod 2^{16}) \in [0, 3328]$

### 7.2 Empirical SAC Diffusion (Measured Across All 512 Input Bits, 128 Trials)

| Round | Mean Plaintext HD (Ideal = 256.0) | Flip Rate | Min / Max HD | Key HD | Tweak HD |
|---|---|---|---|---|---|
| 1 | 64.54 | 12.61% | 1 / 147 | 128.21 | 127.79 |
| 2 | 190.00 | 37.11% | 107 / 278 | 255.57 | 255.07 |
| **3** | **255.27** | **49.86%** | **220 / 287** | **255.35** | **254.25** |
| 7 | 255.16 | 49.84% | 216 / 282 | 256.85 | 256.69 |
| **14** | **255.65** | **49.93%** | **225 / 288** | **256.46** | **257.36** |

*Note (GD-9):* In a single-feed Feistel, flipping a bit in $L$ alters only 1 bit in the output of round 1 (hence min HD = 1 at round 1); full 512-bit SAC saturation is achieved by round 3, leaving an $11$-round ($4.6\times$) safety margin.

---

## 8. Tornado-4D-TAE Mode Specification (GD-6, GD-8)

Given 512-bit master key $K$, 128-bit unique nonce $N = (N_0, N_1) \in \mathcal{R}_{64}^2$, associated data $A$, and plaintext $M$:
Let $a = \lfloor |A| / 64 \rfloor$, $A^*$ be the final $|A| \bmod 64$ bytes (if non-empty), $m = \lfloor |M| / 64 \rfloor$, and $M^*$ be the final $|M| \bmod 64$ bytes (if non-empty). Define $\mathrm{ozs}(X)$ as padding $X$ with `0x80` followed by `0x00` bytes to 64 bytes.

### 8.1 Tweak Domain Separation Table

| Phase / Block Type | $T_0$ (Domain) | $T_1$ (Counter / Length) | $T_2$ (Nonce Low) | $T_3$ (Nonce High) |
|---|---|---|---|---|
| Full AD Block $A_i$ ($0 \le i < a$) | `0x0100000000000000` | $i$ | $N_0$ | $N_1$ |
| Partial Final AD $A^*$ ($|A^*| \in [1, 63]$) | `0x0200000000000000` | $|A^*|$ | $N_0$ | $N_1$ |
| Full Message Block $M_i$ ($0 \le i < m$) | `0x1000000000000000` | $i$ | $N_0$ | $N_1$ |
| Partial Final Mask $M^*$ ($|M^*| \in [1, 63]$) | `0x2000000000000000` | $m$ | $N_0$ | $N_1$ |
| Final Tag Generation | `0x8000000000000000` | $(|A| \bmod 64) \mid ((|M| \bmod 64) \ll 8)$ | $N_0$ | $N_1$ |

### 8.2 Mode Equations
1. **AD Checksum ($\Sigma_A \in \mathcal{R}_{64}^8$):**
   $$\Sigma_A = \left(\bigoplus_{i=0}^{a-1} E_K^{(\mathtt{0x01}\parallel 0^{56},\; i,\; N_0,\; N_1)}(A_i)\right) \oplus \left[E_K^{(\mathtt{0x02}\parallel 0^{56},\; |A^*|,\; N_0,\; N_1)}(\mathrm{ozs}(A^*)) \text{ if } |A^*| > 0\right]$$
   (If $|A| = 0$, $\Sigma_A = 0^{512}$.)
2. **Ciphertext & Plaintext Checksum ($\Sigma_M \in \mathcal{R}_{64}^8$):**
   $$C_i = E_K^{(\mathtt{0x10}\parallel 0^{56},\; i,\; N_0,\; N_1)}(M_i) \quad (0 \le i < m)$$
   $$C^* = M^* \oplus \left[E_K^{(\mathtt{0x20}\parallel 0^{56},\; m,\; N_0,\; N_1)}(0^{512})\right]_{0 \dots |M^*|-1} \quad (\text{if } |M^*| > 0)$$
   $$\Sigma_M = \left(\bigoplus_{i=0}^{m-1} M_i\right) \oplus \left[\mathrm{ozs}(M^*) \text{ if } |M^*| > 0\right]$$
   (If $|M| = 0$, $\Sigma_M = 0^{512}$.)
3. **256-Bit Authentication Tag ($\tau \in \mathcal{R}_{64}^4$):**
   $$U = E_K^{(\mathtt{0x80}\parallel 0^{56},\; (|A|\bmod 64) \mid ((|M|\bmod 64)\ll 8),\; N_0,\; N_1)}(\Sigma_M) \oplus \Sigma_A$$
   $$\tau = (U_0, U_1, U_2, U_3)$$
4. **Verification & Zero-Release Requirement:** Decryption MUST compute $\tau'$, compare $\tau \stackrel{?}{=} \tau'$ in constant time, and immediately zeroize all decrypted plaintext buffers before returning `AUTH_FAILURE` if verification fails.

---

## 9. Auxiliary Modes (Out of Core AEAD Scope)

The repository additionally provides two optional application-level constructions built on the same $E_K^T$ core (not required for NIST AEAD compliance):
* **Streaming TAE (`include/tornado4d_stream.hpp`):** Incremental `SealCtx` / `OpenCtx` processing arbitrary-length streams in $O(1\text{ MiB})$ memory, producing identical ciphertexts and tags to one-shot TAE.
* **Zero-Keccak Memory-Hard KDF (`include/tornado4d_kdf.hpp`):** Sequential chain-with-skip password-to-key derivation using $E_K^T$ with salt injected via tweak words.
