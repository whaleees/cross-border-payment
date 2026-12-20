# Azka's current implementation, step by step

How the Verifiable Shuffle and Sliding-Window Compliance code works **today**,
before any of the changes planned in `Integrasi_IBC_Shuffle_Azka_Kresna-2.pdf`.

| | |
|---|---|
| Repository | `TA/dev/identity-binding-commitment` |
| Branch / commit | `azka`, `f97211a` "feat: azka" (27 Jul 2026) |
| Size | about 10 000 lines of Rust |
| State (checked 12 Oct 2026) | `cargo test --release --lib`: 265 passed, 0 failed. `full_pipeline_demo` runs end to end. |
| Azka's own notes | `papers/brief/context.md` and the other `papers/brief/*.md` files in that repo |

All links below are relative to this file and point into that repository. They
only resolve while the `azka` branch is checked out there.

---

## Contents

0. [Terms used](#0-terms-used)
1. [The big picture: one round](#1-the-big-picture-one-round)
2. [Setup: three separate generator sets](#2-setup-three-separate-generator-sets)
3. [Step 1: build the transaction ledger](#3-step-1-build-the-transaction-ledger)
4. [Stage 1: verifiable shuffle](#4-stage-1-verifiable-shuffle)
5. [Stage 2: verified expiry (Alur B only)](#5-stage-2-verified-expiry-alur-b-only)
6. [Stage 3: sum](#6-stage-3-sum)
7. [Stage 4: threshold check (Persephone)](#7-stage-4-threshold-check-persephone)
8. [Final decision](#8-final-decision)
9. [How to run it](#9-how-to-run-it)
10. [Known limitations of the current code](#10-known-limitations-of-the-current-code)
11. [File map](#11-file-map)

---

## 0. Terms used

- **Commitment.** A sealed envelope for a number: `c = v·g + r·h`. It hides `v`
  (thanks to the random `r`) and you can't later open it to a different `v`.
- **Generator.** A fixed public curve point such as `g` or `h`. "Independent
  generators" means nobody knows how to write one as a multiple of another.
- **Homomorphic.** Adding two commitments adds what's inside:
  `(v1·g + r1·h) + (v2·g + r2·h) = (v1+v2)·g + (r1+r2)·h`.
- **Re-randomize.** Add `ρ·h` to a commitment. The value inside stays the same,
  but the commitment looks brand new, so nobody can match it to the old one.
- **Permutation `π`.** A secret reordering of positions `0..N-1`.
- **Sigma protocol.** A 3-message proof: the prover commits, the verifier sends a
  random challenge, the prover answers.
- **Challenge.** The verifier's random number in a Sigma protocol. Soundness
  depends on the prover **not knowing it in advance**.

Code uses additive notation (`v·g + r·h`). The PDFs write the same thing
multiplicatively (`g^v · h^r`).

---

## 1. The big picture: one round

One round covers **one user's own N transactions**. The demo calls the user
"Carol". PayPay is the prover; Alipay+ is the verifier.

```
                PayPay (prover)                                Alipay+ (verifier)
step 1   commit to values v_i and ages a_i        -- c_i, c_age_i -->
stage 1  shuffle + re-randomize the ledger        -- c', proof -->   check shuffle proof
stage 2  (Alur B) zero one old transaction        -- proof -->       check expiry proof
stage 3  S^T = sum of values (kept secret)                           c_S^T = sum of commitments
stage 4  prove 0 <= S^T <= threshold              -- proofs -->      c_xt == c_S^T ?  check proofs
                                                                     -> accept / reject
```

The demo runs two flows:

| Flow | Stages | Meaning |
|---|---|---|
| **Alur A** | 1 -> 3 -> 4 | Shuffle, sum, threshold check. Nothing expires. |
| **Alur B** | 1 -> 2 -> 3 -> 4 | As Alur A, plus old transactions (age >= 12 months) are zeroed first. |

The "sliding window" is **not** a time-based selection proven in zero knowledge.
It works like this: each transaction carries a committed **age in months**, and
Stage 2 can zero a transaction whose age is at least 12. Whatever isn't zeroed
counts toward the window total.

The orchestration lives in
[full_pipeline_demo.rs](../../identity-binding-commitment/examples/full_pipeline_demo.rs).
There is no library-level "round" function; the round exists only in that example.

---

## 2. Setup: three separate generator sets

Every generator is derived by hashing a public label to a curve point (SHA-512,
Ristretto). There are three independent sets:

| Set | Generators | Label prefix | Used for |
|---|---|---|---|
| `VectorCommitParams` | `g_1..g_n`, `h` | `.../shuffle/vector-generator`, `.../shuffle/blinding-generator` | The shuffle's grid commitments **and** the ledger commitments `c_i = v_i·g_1 + r_i·h` |
| `ScalarCommitParams` | `g`, `h` | `.../shuffle/scalar-generator`, `.../shuffle/scalar-blinding-generator` | Sum (Stage 3), Persephone (Stage 4), and small inner gates |
| IBC `PublicParams` | `g_iden`, `g_val`, `g_ran` | `LABEL_G_IDEN` etc. | **Not used anywhere in Azka's code** |

Code: [vector_commitment.rs](../../identity-binding-commitment/src/vector_commitment.rs),
[scalar_commitment.rs](../../identity-binding-commitment/src/shuffle/bayer_groth/scalar_commitment.rs).

Note the **single `h`** in `VectorCommitParams`. It does two jobs at once: it
blinds the grid commitments, and it re-randomizes the ledger in Stage 1.

---

## 3. Step 1: build the transaction ledger

Prover side, in `main()` of the demo.

1. Make up N synthetic transactions:
   - values: a fixed total budget of 500 000 split across N, with a mild spread;
   - ages: transaction 0 is always 15 months old; the others cycle through 1..24 months.
2. Commit to every value and every age, two generators each, **no identity**:

   ```
   c_i     = v_i · g_1 + r_i  · h        (VectorCommitParams)
   c_age_i = a_i · g_1 + ra_i · h        (VectorCommitParams)
   ```

3. Separately, commit to the same values a second time under the **other**
   generator set, for Stages 3 and 4:

   ```
   c_scalar_i = v_i · g + s_i · h        (ScalarCommitParams)
   ```

   No proof links `c_scalar_i` to `c_i`. The demo's own doc comment says these are
   built "by simple fiat" from the same plaintext.

The verifier is simply handed `c_i`, `c_age_i` and `c_scalar_i`. Nothing proves who
they belong to.

---

## 4. Stage 1: verifiable shuffle

**Goal.** PayPay reorders the ledger and proves the new list is the old list,
reordered and re-randomized, without revealing the order or any value.

**Statement proven:**

```
c'_i = c_{π(i)} + ρ_i · h      for some secret permutation π and secret ρ_i
```

Main type: `ShuffleArgumentPure`
([shuffle_argument_pure.rs](../../identity-binding-commitment/src/shuffle/bayer_groth/shuffle_argument_pure.rs)),
based on Bayer–Groth 2012.

### 4.1 Prover steps

1. **Pick a secret permutation** `π` (Fisher–Yates with `OsRng`) and random `ρ_i`.
2. **Shuffle and re-randomize:** `c'_i = c_{π(i)} + ρ_i·h`. The output `c'` is public.
3. **Lay N out as a grid.** `choose_grid(N)` picks `m = ceil(sqrt(N))` rows and
   `n = ceil(N/m)` columns, so `M = m·n >= N`. The extra slots are padding: they
   map to themselves under `π` and hold the identity point, so they cancel out of
   every check.
4. **Encode the permutation twice.** With verifier challenge `x`:

   ```
   a_i = π(i) + 1               the permutation as plain numbers 1..M
   b_i = x^(π(i)+1)             the same permutation "in the exponent" of x
   ```

   Commit to each row of `a` and of `b`: `c_A_rows`, `c_B_rows` (`m` commitments each).
5. **Product argument: "a and b use the same π".** With challenges `y`, `z`, prove

   ```
   ∏_i (y·a_i + b_i − z)  ==  ∏_{i=1..M} (y·i + x^i − z)
   ```

   The right side is public. The two sides match for random `y, z` only if the
   pairs `(a_i, b_i)` are a reordering of the pairs `(i, x^i)`. That means the same
   `π` was used in both. The "pure" version proves this product in two parts:
   - `HadamardProductArgument` (§5.1): folds the `m` rows into one row by
     multiplying entry by entry, using a single `ZeroArgument` (§5.2);
   - `SingleValueProductArgument` (§5.3): proves the product of that row's `n`
     entries equals the public target.
6. **Consistency argument: "c' really is c reordered by that π".** The verifier can
   compute `L = Σ_j x^(j+1) · c_j` from the old list alone. If step 2 was honest:

   ```
   Σ_i b_i · c'_i  =  Σ_i x^(π(i)+1) · c_{π(i)}  +  (Σ_i ρ_i·b_i) · h  =  L − ρ'·h
   with  ρ' = −Σ_i ρ_i · b_i
   ```

   `ShuffleConsistencyArgumentSqrt` proves `Σ b_i·c'_i + ρ'·h = L` **without
   revealing b**. It reuses `c_B_rows`, so both halves talk about the same `b`.
   Internally this is Bayer–Groth's multi-exponentiation argument (§4): send
   `2m−1` "diagonal" points plus one row opening, instead of all N values.
7. **Send:** `c'`, and the proof `(c_A_rows, c_B_rows, product_proof, consistency_proof)`.

### 4.2 Verifier steps

1. Pad `c` and `c'` the same way (padding depends only on public N).
2. Compute `c_Dz_rows = y·c_A_rows + c_B_rows − commit(z,…,z)` itself, from the
   prover's row commitments, so the prover can't choose it.
3. Compute the public target `∏ (y·i + x^i − z)` and `L = Σ x^(j+1)·c_j`.
4. Accept iff `product_proof` **and** `consistency_proof` both verify.

### 4.3 The three versions in the code

All three prove the same statement. They differ only in how the two halves are built.

| Version | File | Product part | Consistency part |
|---|---|---|---|
| Ad-hoc | [shuffle_argument.rs](../../identity-binding-commitment/src/shuffle/bayer_groth/shuffle_argument.rs) | `ProductArgument`: pulls each `d_i` into its own commitment (`CoordinateLinkArgument`), then a chain of partial products. O(N) | `ShuffleConsistencyArgumentSqrt`, O(√N) |
| **Pure** (used by the pipeline) | [shuffle_argument_pure.rs](../../identity-binding-commitment/src/shuffle/bayer_groth/shuffle_argument_pure.rs) | `ProductArgumentPure` (Hadamard + single-value), O(√N) | same, O(√N) |
| Bulletproofs-style | [shuffle_argument_bulletproof.rs](../../identity-binding-commitment/src/shuffle/bayer_groth/shuffle_argument_bulletproof.rs) | ad-hoc `ProductArgument` with `m = 1` | `ShuffleConsistencyArgumentIpa` (inner-product argument, log N rounds) |

Azka's measurements (`papers/brief/context.md`, `examples/shuffle/compare.rs`), not re-run here:

| N | Pure: prove / verify / size | Ad-hoc: prove / verify / size | Bulletproofs: prove / verify / size |
|---|---|---|---|
| 100 | 40.6 ms / 5.2 ms / 4.09 KB | 55.3 ms / 16.9 ms / 12.97 KB | 45.3 ms / 29.4 ms / 13.41 KB |
| 1 000 | 899 ms / 16.9 ms / 12.34 KB | 1.01 s / 109 ms / 105.97 KB | 343 ms / 215 ms / 97.78 KB |
| 10 000 | 28.7 s / 115 ms / 37.84 KB | 27.5 s / 1.33 s / 966.84 KB | 5.64 s / 3.51 s / 1.50 MB |

### 4.4 Challenges

Every challenge (`x, y, z`, `fold`, `bilinear`, `zero`, `single`, `challenge`) is a
**function parameter**. The demo draws them all with `OsRng` before calling
`prove`, then passes the same values to `verify`. There is no Fiat-Shamir: the
transcript helpers Azka added to `transcript.rs` (`append_point_vec`,
`challenge_scalars`, …) are never called.

---

## 5. Stage 2: verified expiry (Alur B only)

**Goal.** Zero the value of **one** transaction that is at least 12 months old,
without revealing which one.

Main type: `ExpiryUpdateArgument`
([expiry_update_argument.rs](../../identity-binding-commitment/src/oblivious_update/expiry_update_argument.rs)).

**Key trick.** Shuffle again with a fresh secret `π'` chosen so that the target
transaction lands in the **last** position (`N−1`). Because `π'` is secret and
fresh, "always the last position" reveals nothing about which original
transaction it was.

### 5.1 Prover steps

1. Choose a target `k` whose age is >= 12, and a fresh `π'` with `π'(N−1) = k`.
2. Build `a`, `b`, `c_A_rows` and `c_B_rows` **once** from `π'`, and run the
   **ad-hoc** `ProductArgument` once.
3. Shuffle the **value** list and prove consistency against `c_B_rows`.
4. Shuffle the **age** list with the same `π'` and prove consistency against the
   **same** `c_B_rows`. Sharing `c_B_rows` is what keeps each value paired with
   its own age.
5. Commit to the forced change `c_delta = −v_k·g_1 + r_delta·h`. The verifier
   computes the zeroed slot itself: `c_value_final = c'_{N−1} + c_delta`.
6. Make `c_new_balance = 0·g + r_new·h` under `ScalarCommitParams`, and **publish
   `r_new`** (field `r_new_balance`).
7. `switch_proof` (a `ValueSwitchGate`): `c_value_final` and `c_new_balance` hold the
   same value, even though they use different generator sets.
8. Make `c_age_scalar = age_k·g + r·h` under `ScalarCommitParams`.
   `age_switch_proof` (`ValueSwitchGate`): the age at slot `N−1` is the same value
   as `c_age_scalar`.
9. `age_proof` (a `MultNnpGate`, see §7.2): `(age_k − 12) · 1 >= 0`, run on
   `c_age_scalar − 12·g`.

### 5.2 Verifier steps

1. Check the product proof and **both** consistency proofs.
2. Compute `c_value_final = c'_{N−1} + c_delta` and check `switch_proof`.
3. Check `c_new_balance == r_new · h`. That proves it holds 0, but only because
   `r_new` was revealed.
4. Check `age_switch_proof`, then `age_proof` on `c_age_scalar − 12·g`.

All of `switch_proof`, `age_switch_proof` and `age_proof` are **fields of the one
proof object** and are verified inside `ExpiryUpdateArgument::verify`.

### 5.3 The `ValueSwitchGate`

Proves two commitments under **different** generator pairs hold the same `v`
([value_switch_gate.rs](../../identity-binding-commitment/src/oblivious_update/value_switch_gate.rs)):

```
P_A = v·g_A + r_A·h_A,   P_B = v·g_B + r_B·h_B
prover:   T_A = d_v·g_A + d_A·h_A,   T_B = d_v·g_B + d_B·h_B     (same d_v in both)
verifier: challenge e
prover:   z_v = d_v + e·v,  z_A = d_A + e·r_A,  z_B = d_B + e·r_B
accept iff  z_v·g_A + z_A·h_A == T_A + e·P_A   and   z_v·g_B + z_B·h_B == T_B + e·P_B
```

The single shared `z_v` is what forces both commitments to hold the same `v`. It
only works on **two-generator** commitments.

### 5.4 Expiring more than one transaction

`--expire=K` runs **K separate proofs**, each against the same Stage-1 output and
each with its own fresh `π'`. Each proof's shuffled output is not passed on to the
next one.

### 5.5 The other update type (not used by the pipeline)

`ObliviousUpdateArgument`
([oblivious_update_argument.rs](../../identity-binding-commitment/src/oblivious_update/oblivious_update_argument.rs))
adds a **free, secret** change `delta` to one hidden slot. It uses the same "last
position" trick, then a `ValueSwitchGate` plus a `ZkrpGate` to show the new balance
is in `[0, B]`.

---

## 6. Stage 3: sum

[sum_verification/mod.rs](../../identity-binding-commitment/src/sum_verification/mod.rs).
No new proof is needed, because commitments add up:

```
prover:    S^T = Σ v_i,   r_sum = Σ s_i                  (sum_witness, kept secret)
verifier:  c_S^T = Σ c_scalar_i  =  S^T·g + r_sum·h      (sum_commitments, from public data)
```

The prover never sends `S^T` or `r_sum`. Stage 4 receives the commitment only.

**Which commitments get summed:**

- **Alur A:** the original `c_scalar_i` from step 1. The Stage 1 output
  (`_c_prime_a`) is thrown away.
- **Alur B:** the same `c_scalar_i`, except each expired transaction's entry is
  replaced by its `c_new_balance`
  ([full_pipeline_demo.rs:415-422](../../identity-binding-commitment/examples/full_pipeline_demo.rs#L415-L422)).
  The code finds those entries by their **original** index.

---

## 7. Stage 4: threshold check (Persephone)

**Goal.** Prove `0 <= S^T <= threshold` without revealing `S^T`.
In the demo, threshold = 700 000.

### 7.1 The idea: one product instead of two comparisons

```
l <= x <= u   is the same as   (u − x)·(x − l) >= 0
```

That reduces a range check to proving that **one product is non-negative**.

### 7.2 `MultNnpGate`: proving `w1·w2 >= 0`

[mult_nnp_gate.rs](../../identity-binding-commitment/src/range_check/persephone/mult_nnp_gate.rs),
Persephone Protocol 2. It is based on Legendre's three-square theorem:

```
4·w1·w2 + 1 = y1² + y2² + y3²  has a whole-number solution   iff   w1·w2 >= 0
```

1. The prover finds `y1, y2, y3` (exhaustive search), commits to them, and sends a
   hash `Λ` of its masking commitments.
2. The verifier sends a challenge `γ`. This is a **small** number, at most 2^16,
   as the paper intends; soundness is about `1/C` per run.
3. The prover answers with masked values `z_i, t_i, τ`.
4. The verifier checks that `z_1..z_3` are small enough, rebuilds the masking
   commitments, and accepts iff their hash equals `Λ`.

Demo parameters (`MultNnpParams::demo_scale`): values up to 2^20, masks up to
2^40, challenges up to 2^16. These are simplified from the paper's
security-parameter formulas.

### 7.3 `ChainInit` and `VerifyRangesStep`

[chain_argument.rs](../../identity-binding-commitment/src/range_check/persephone/chain_argument.rs),
Persephone Protocol 1.

- **`ChainInit`** (run once) proves the bounds are valid, `0 <= l0 <= u0 <= B`,
  with two `MultNnpGate`s: `l0·(B − l0) >= 0` and `(u0 − l0)·(B − u0) >= 0`.
  The demo uses `l0 = 0`, `u0 = B = threshold`.
- **`VerifyRangesStep`** (run per value) publishes `c_xt = commit(x_t)`, proves
  `(u − x_t)·(x_t − l) >= 0` with one `MultNnpGate`, and refreshes the bound
  commitments for the next step with two `CommitmentRefresh` proofs
  ([commitment_refresh.rs](../../identity-binding-commitment/src/range_check/persephone/commitment_refresh.rs)).

The chain is built for **many** sequential values: after `ChainInit`, each new
value costs one gate. The pipeline uses it for **one** value, `x_t = S^T`.

### 7.4 Steps in the pipeline

1. Prover: `ChainInit.prove(B = 700 000, l0 = 0, u0 = 700 000)`.
2. Verifier: `ChainInit.verify` returns the trusted `c_l0`, `c_u0`.
3. Prover: `VerifyRangesStep.prove(x_t = S^T, r_xt = r_sum)`.
4. Verifier: check **`step.c_xt == c_S^T`**. This is what ties the range proof to
   the transactions; without it, `step.verify` would also accept a made-up `x_t`.
5. Verifier: `step.verify(...)`.

The demo passes fixed numbers as these challenges: `71, 73` for `ChainInit`,
`100, 200, 300` for the step, and `42 + round` for the Stage 2 age gate.

---

## 8. Final decision

```
Alur A: accept  iff  shuffle ok  and  ChainInit ok  and  step.c_xt == c_S^T  and  step ok
Alur B: accept  iff  the same  and  every expiry proof ok
```

In the demo, a failed shuffle, expiry or `ChainInit` proof stops the program with
`assert!` / `expect`. Only the last two checks feed the printed accept or reject.

---

## 9. How to run it

From `TA/dev/identity-binding-commitment`, branch `azka`. On this machine, use
**PowerShell**: Git Bash can't find the MSVC linker (`link.exe`).

```powershell
git checkout azka
cargo test --release --lib                                              # 265 tests
cargo run --release --example full_pipeline_demo -- --n=10 --expire=2   # both flows
```

Measured on 12 Oct 2026 with `--n=10 --expire=2`:

| | Time |
|---|---|
| Stage 1 shuffle, prove / verify | ~7.5 ms / ~2.7–3.7 ms (proof 1.69 KB) |
| Stage 2 expiry, prove / verify (per expiry) | ~16–17 ms / ~8–9 ms |
| Stage 4 `ChainInit`, prove / verify (proof 960 B) | ~2.3–2.9 ms / ~1.9 ms |
| Stage 4 `VerifyRangesStep`, prove / verify (proof 672 B) | 1.4 ms (A) and 14.3 ms (B) / ~1.1 ms; prove time depends on the three-square search |
| Alur A total | 17.9 ms |
| Alur B total | 80.6 ms |

Per-stage demos:

| Stage | Example name |
|---|---|
| 1 (pure / ad-hoc / Bulletproofs) | `shuffle_argument_pure_demo`, `shuffle_argument_adhoc_demo`, `shuffle_argument_bulletproof_demo` |
| 1, all three compared by N | `shuffle_compare -- --methods=adhoc,pure,bulletproof 100 1000` |
| 2 | `oblivious_update_expiry_demo`, `oblivious_update_demo` |
| 3 + 4 | `sum_verification_demo` |
| 4 (chained vs naive) | `persephone_demo`, `persephone_compare` |

---

## 10. Known limitations of the current code

Each item below was checked in the code at commit `f97211a`.

1. **No Fiat-Shamir.** Every challenge is a parameter, so a prover who knows the
   challenges in advance can cheat. The demo fixes the Persephone challenges
   (`71, 73, 100, 200, 300`,
   [full_pipeline_demo.rs:287](../../identity-binding-commitment/examples/full_pipeline_demo.rs#L287)).
   The demo shows the code is correct for an honest prover; it does not show the
   protocol is sound.
2. **The shuffled data is not what gets summed.** Stage 3 sums the separate
   `c_scalar_i` list (step 1.3), which has no proof linking it to `c_i`. In Alur A,
   the Stage 1 output is discarded
   ([line 271](../../identity-binding-commitment/examples/full_pipeline_demo.rs#L271)).
   And because `c_scalar_i` stays the same every round, it can be linked across
   rounds, which undoes what the shuffle was for.
3. **The Stage 3 "verifier" in Alur B uses secret information.** It replaces entries
   at the expired transactions' **original** indices
   ([lines 415-422](../../identity-binding-commitment/examples/full_pipeline_demo.rs#L415-L422)).
   A real verifier doesn't know those indices.
4. **Multiple expiries are not chained.** The K proofs all run against the same
   input, so nothing stops the same transaction from being "expired" twice.
5. **Age is whatever PayPay committed.** It isn't tied to timestamps or the request
   time `T`, nothing ages it month by month, and nothing proves who created it.
   Adding a **new** transaction to the ledger isn't implemented.
6. **`r_new` is revealed inside the expiry proof.** `r_new_balance` is a public field,
   and `ExpiryUpdateArgument::verify` checks `c_new_balance == r_new·h`
   ([expiry_update_argument.rs:367](../../identity-binding-commitment/src/oblivious_update/expiry_update_argument.rs#L367)).
7. **No identity anywhere.** All commitments are two-generator. Kresna's IBC
   `Commitment` appears only in doc comments, so nothing shows the N transactions
   belong to one user. The `azka` branch also split off (`bd595f0`) before Π.IDEq
   and Π.VVer existed.
8. **One `h` for two jobs.** The shuffle's blinding generator is also the
   re-randomization generator (`l += pp_row.h * rho_prime`,
   [shuffle_consistency_argument_sqrt.rs:116](../../identity-binding-commitment/src/shuffle/bayer_groth/shuffle_consistency_argument_sqrt.rs#L116)).
   Any switch to IBC's `g_ran` must change both jobs together, or split them.

How this lines up with the integration PDF's Alur A+ / B+ design (see `../integration-fix/`):

- **Addressed by the design:** items 1, 2, 3 and 7.
- **Intended, but not reachable as written:** item 6. The PDF deletes the
  `c_new = h^r_new` line from the pseudocode but keeps `ExpiryUpdateArgument`
  "unchanged", and that check lives inside it.
- **Not covered:** items 4, 5 (the age value itself) and 8.

---

## 11. File map

Paths are inside `identity-binding-commitment/`.

| File | What it is |
|---|---|
| `examples/full_pipeline_demo.rs` | The whole round, Alur A and B, with timings |
| `src/vector_commitment.rs` | `VectorCommitParams`, `commit_vector` |
| `src/shuffle/bayer_groth/scalar_commitment.rs` | `ScalarCommitParams`, `commit_scalar` |
| `src/shuffle/bayer_groth/shuffle_argument_pure.rs` | Stage 1, pure Bayer–Groth (used by the pipeline) |
| `src/shuffle/bayer_groth/shuffle_argument.rs` | Stage 1, ad-hoc; also `choose_grid`, padding, `public_target`, `compute_l` |
| `src/shuffle/bayer_groth/shuffle_argument_bulletproof.rs` | Stage 1, Bulletproofs-style variant |
| `src/shuffle/bayer_groth/product_argument_pure.rs` | Hadamard + single-value product (§5) |
| `src/shuffle/bayer_groth/hadamard_product_argument.rs`, `zero_argument.rs`, `single_value_product_argument.rs` | The three §5 sub-arguments |
| `src/shuffle/bayer_groth/product_argument.rs`, `coordinate_link_argument.rs`, `sum_product_argument.rs` | Ad-hoc product argument (used by Stage 2) |
| `src/shuffle/bayer_groth/shuffle_consistency_argument_sqrt.rs`, `multiexp_argument_sqrt.rs` | Consistency half, O(√N) |
| `src/shuffle/bayer_groth/shuffle_consistency_argument_ipa.rs`, `inner_product_argument.rs` | Consistency half, Bulletproofs-style |
| `src/oblivious_update/expiry_update_argument.rs` | Stage 2, verified expiry |
| `src/oblivious_update/oblivious_update_argument.rs` | Stage 2, free-delta update (not in pipeline) |
| `src/oblivious_update/value_switch_gate.rs` | Same value under two generator sets |
| `src/sum_verification/mod.rs` | Stage 3 |
| `src/range_check/persephone/chain_argument.rs` | Stage 4: `ChainInit`, `VerifyRangesStep` |
| `src/range_check/persephone/mult_nnp_gate.rs` | ZK-MultNNP, `w1·w2 >= 0` |
| `src/range_check/persephone/commitment_refresh.rs` | Same value, fresh randomness |
| `src/range_check/persephone/zkrp_gate.rs` | `0 <= x <= B` (naive baseline, `ObliviousUpdateArgument`) |
| `papers/brief/*.md` | Azka's own design and benchmark notes |
