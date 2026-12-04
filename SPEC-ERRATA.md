# Tornado-4D v5.0 — Specification Errata & Proposed Amendments

Errata against `docs/Tornado-4d-Math.md` (the formal specification), each with a
concrete proposed resolution. Items E-1 … E-4 are documentation-level; E-5 is
a wire-format change requiring coordinated KAT regeneration with the reference
implementation; E-6 requires vectorized kernels.

## E-1. C7 constant — one-ULP erratum (confirmed)
The spec lists C7 = 0xB17217F7D1CF79AC for ⌊(ln 2)·2⁶⁴⌋. Verified at 90-digit
precision: (ln 2)·2⁶⁴ = 0xB17217F7D1CF79AB.7886306997…, so the floor is
**0xB17217F7D1CF79AB**. C2…C6 recompute exactly; C0/C1 are the published
frac(π)/frac(e) words.
**Resolution options:** (a) correct the listed hex to …9AB, or (b) restate
C7's derivation as round-half-up. This implementation currently follows the
LISTED value (…9AC) for interop — see SPEC-DECISIONS GD-2.

## E-2. Whitening-exit pairing ambiguity
`C = (R(14), L(14)) ⊞ WKout` with `WKout = (SL(K), SR(K))` admits two
readings: component-wise on the serialized 8-word vectors (pairs R(14)↔SL,
L(14)↔SR — what this implementation does, GD-1), or semantically by half
(R(14)↔SR, L(14)↔SL).
**Resolution:** pin one pairing explicitly in §6.

## E-3. Tag tweak T1 bit layout unpinned
§8 writes the tag T1 as "(|A| mod 64) ∥ (|M| mod 64)" without a bit layout.
Implemented (GD-6) as `(|A| mod 64) | ((|M| mod 64) << 8)`.
**Resolution:** pin the layout in §8.

## E-4. §7 round-1 SAC row is impossible as labeled
The table's round-1 row (mean 128.4, min 104) cannot hold over "all 512
plaintext bits": in a single-feed Feistel, an L-half bit flip yields exactly
1 flipped bit after round 1. Measured over all 512 positions (this
implementation, 128 trials): round 1 mean 64.30, range [1, 148]; full
saturation at round 3 (50.01%), matching the table's round-3 milestone.
**Resolution:** either restrict the measurement to right-half flips and say
so, or republish the table from the honest all-positions run.

## E-5. Boundary clamp: fold amendment — ADOPTED
§3 says "clamped at the top boundary h = 19, u' ≤ 2284". A min-clamp collapses
~1044 distinct u' values into one output whenever h' = 19. Measured (make
analyze): **1.0813% of 𝒢 output lanes were exactly 0xFFFF** vs 0.0015% uniform
— a ~700× statistical spike inside the round function (it did not visibly leak
to ciphertext bytes; stage-4 ARX absorbed it there).
**ADOPTED AMENDMENT (this repository):** replace the clamp with a fold — when
h' = 19, use u' mod 2285, branchlessly. Injectivity note: at h' = 19 the lane
map cannot be injective at all (pigeonhole: 3329 residues into 2285 slots);
the fold's worst-case preimage ratio is 2:1 versus the clamp's 1044:1, and for
h' ≤ 18 the map remains the injective identity (3328 + 18·3329 = 63250 ≤
65535). Post-adoption, the standing check in `make analyze` reads the uniform
rate. All KAT vectors changed with this amendment; every implementation must
adopt the same fold to interoperate.

## E-6. §7 performance figures are unvalidated
The 1.10–1.35 cpb (4-way AVX2) and 0.48–0.65 cpb (8-way AVX-512) figures have
no backing kernel in this repository. Measured scalar constant-time baseline:
run `make bench`. Re-derive the §7 table from real vectorized kernels.

## E-7. Key-schedule round-index injection is weak (adopted as GD-11)
§5.1 defines T(K)r = (r, r ⊕ 0x9E3779B97F4A7C15, ROTL64(r, 17), ROTL64(r, 43)).
For r ≤ 13, ROTL64(r, k) = r << k: words 2–3 carry only 4 varying bits at
fixed positions. This implementation strengthens words 2–3 to rotl64(C3, r)
and rotl64(C1, r) (full-entropy constants rotated by r). Wire-format change;
KATs in this repository reflect the strengthened version.
