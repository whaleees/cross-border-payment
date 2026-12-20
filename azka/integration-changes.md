# Integration changes, step by step

What `Integrasi_IBC_Shuffle_Azka_Kresna-2.pdf` changes, on both sides, so that
Azka's verifiable shuffle and sliding-window compliance run on top of Kresna's
Identity-Binding Commitment (IBC).

| | |
|---|---|
| Source | `Integrasi_IBC_Shuffle_Azka_Kresna-2 (1).pdf`, draft 3 Oct 2026, 14 pages (kept in `TA/dev/identity-binding-commitment/`) |
| "Before" | Azka's code as it is today: [current-implementation.md](current-implementation.md) |
| Review of the PDF | [../integration-fix/](../integration-fix/README.md), which lists 10 issues. Cited below as "review issue n" and, for the corrected text, "F1–F10" ([07-document-fixes.md](../integration-fix/07-document-fixes.md)) |
| Status (13 Oct 2026) | **Kresna's side: done** in `dev/ibc` (commits of 6 Oct; 104 unit + 19 integration tests pass). **Azka's side: not started** (`azka` branch unchanged since 27 Jul). |

Items marked **(new)** were found while writing this document. They are not in the PDF
or in the review.

---

## Contents

0. [The problem the PDF solves](#0-the-problem-the-pdf-solves)
1. [The two new lemmas](#1-the-two-new-lemmas)
2. [Kresna's side: six interface additions](#2-kresnas-side-six-interface-additions)
3. [Azka's side, part by part](#3-azkas-side-part-by-part)
4. [The two flows after the changes](#4-the-two-flows-after-the-changes)
5. [What this fixes in the current code](#5-what-this-fixes-in-the-current-code)
6. [Corrections to apply to the PDF](#6-corrections-to-apply-to-the-pdf)
7. [Still open after integration](#7-still-open-after-integration)
8. [Work order and status](#8-work-order-and-status)

---

## 0. The problem the PDF solves

Azka commits each transaction with **two** generators and no identity:

```
Azka:    c = v·g + r·h                               (value, blinding)
Kresna:  c = id·g_iden + v·g_val + r·g_ran            (identity, value, blinding)
```

With Azka's form, nothing proves the N transactions in a round belong to one
person. "The total is at most B for this user" then means nothing: a prover could
mix in anyone's transactions, or leave the user's out.

### The three decisions everything rests on (PDF §0)

1. **One round, one user.** All N commitments belong to one registered user, who
   has a registration commitment `c_ref` signed by the KYC issuer. The verifier
   trusts `c_ref` and nothing else up front.
2. **The total `S^T` stays hidden.** It is never opened. A Π.VEq proof shows the
   hidden total is the true sum, and a range proof shows it is at most B.
3. **Three separate privacy layers:**
   - hiding of `id` and `v` comes from IBC;
   - unlinkability between inputs and outputs comes from Azka's shuffle;
   - identity binding comes from Π.MIDEq and Π.TxVer, and is shown only to the
     authorized verifier.

### The one trick that makes the two fit

Set Azka's `(g, h) := (g_val, g_ran)`. A two-generator commitment
`v·g_val + r·g_ran` is then simply an IBC commitment with `id = 0`. Azka's
two-generator proofs (Persephone, the age gate) can keep running unchanged, as
long as something links them to the three-generator ledger. Section 1 gives the
two lemmas that do the linking.

The PDF names the three places in Azka's design that assume two generators (§0.1):

- (a) the Stage 3 sum picks up an extra `N·id·g_iden` term;
- (b) the Stage 2 expiry gate works on two-generator commitments;
- (c) the check `c_new = h^r_new` opens the blinding, which doesn't work with three
  generators.

(a) and (b) are solved by the bridge (Lemma 4), (c) by Π.TxVer.

---

## 1. The two new lemmas

### Lemma 4: bridge from three generators to two

```
c  = id·g_iden + v·g_val + r ·g_ran      the IBC commitment
c~ =             v·g_val + r~·g_ran      a two-generator copy holding the same v

c − c~ = id·g_iden + (r − r~)·g_ran        the g_val term is gone
```

Π.VEq(c, c~) with witness `(id, r − r~)` proves exactly that the difference has no
`g_val` term, i.e. **both hold the same value**. It reveals nothing about `id`,
`v`, `r` or `r~`. Any two-generator proof can then run on `c~`.

### Lemma 5: the homomorphic sum of a round

```
c_1 + c_2 + ... + c_N = (N·id)·g_iden + (Σ v_j)·g_val + (Σ r_j)·g_ran
```

The verifier computes the left side from public commitments alone. A shuffle only
changes the blindings, so this also holds for shuffled commitments.

**Where they are used:** Lemma 4 twice (the age bridge in Stage 2, the sum bridge
in Stage 3); Lemma 5 in Stage 3. Both are corollaries of IBC Theorem 4, not new
protocols. That keeps the split clean: Kresna owns the commitment and its proofs,
Azka owns the round protocol.

---

## 2. Kresna's side: six interface additions

Kresna's protocols do **not** change cryptographically; Theorems 1–6 stay as they
are. What's added is an explicit interface Azka can call as a library. All six
items are already done in `dev/ibc`.

| Step | PDF asks for (p. 3–4) | Done in `dev/ibc` |
|---|---|---|
| K1 Setup | Keep `Setup`. Export the aliasing `g := g_val`, `h := g_ran`, and publish the 32-byte test vectors of the three generators as a shared `pp.json`. | `derive_generators` + the `export_pp` example (`d81281c`). The review also derives Azka's extra generators (the shuffle key `ck`, range-proof keys) from IBC labels, so the discrete-log assumption covers all of them together (review issue 5). |
| K2 Commit, ReRand | State that the value slot is generic (a transaction value *or* an age in months). Add `ReRand(pp, c, ρ) = c · g_ran^ρ` as a named function (Definition 4). | `rerand` and `Opening::rerand` in [../src/commitment.rs](../src/commitment.rs) (`9ba64d6`) |
| K3 ctx | Fix the context format to `ctx = (round_id, stage, slot)`, fixed-width bytes. | A 78-byte `RoundCtx { round_id, stage, vector, slot, prev }` in [../src/ctx.rs](../src/ctx.rs) (`fc54afd`). `vector` (0 = value, 1 = age) was added because the PDF reused `slot` to tell the two vectors apart (review issue 9). `prev` is a hash of the round's earlier messages. |
| K4 Transcript | Let IBC proofs take the caller's Merlin transcript: `Prove(pp, transcript, statement, witness)`. | **Declined** (review issue 1). The spec requires `β = H(ds, pp, statement, ctx, t)` inside each proof. The same binding comes from `ctx.prev`: the round squeezes a hash from its transcript into `prev` right before each IBC proof. |
| K5 Π.VEq note | Add Lemma 4 and Lemma 5 with the two witnesses Azka needs: `(id, r − r~)` for one bridged commitment, `(N·id, Σr_j − r~)` for the round sum. | Tests `lemma4_*`, `lemma5_*`, `hidden_sum_*` in `tests/integration.rs` (`06cd98a`) |
| K6 Π.TxVer note | Note the special case `v' = 0`: `Π.TxVer(c_ref, c_new, 0)` proves a fresh commitment belongs to the registered user and holds 0. | Tests `txver_zero_*` (`f8e7ba8`) |

---

## 3. Azka's side, part by part

Each part shows what the code does **now**, what the PDF changes it **to**, **why**,
and any **correction** the PDF itself needs. Notation in the code stays additive;
the PDF writes `c + h·ρ` as `c · g_ran^ρ`, which is the same thing.

### 3.1 Parameters

- **Now.** Azka has his own generator sets from his own hash labels:
  `VectorCommitParams (g_1..g_n, h)` and `ScalarCommitParams (g, h)`.
- **PDF.** `pp ← IBC.Setup`, with `g := g_val`, `h := g_ran`. Add a unique
  `round_id` for every round; it is the root of every `ctx` in the round.
- **Why.** The bridge (Lemma 4) needs the discrete-log assumption to hold jointly
  over every generator in use.
- **What it means in his code:**
  - `ScalarCommitParams := (g_val, g_ran)`. This is the Persephone domain.
  - `VectorCommitParams`: message generators from `pp.derive_generators("ck", n)`,
    and **`h := g_ran`** **(new)**. The shuffle uses one `h` for two jobs: it blinds
    the shuffle's own row commitments, and it is the re-randomization generator in
    the consistency check
    ([multiexp_argument_sqrt.rs:353](../../identity-binding-commitment/src/shuffle/bayer_groth/multiexp_argument_sqrt.rs#L353)).
    `IBC.ReRand` adds `ρ·g_ran`, so the check only passes if `h` is `g_ran`.

### 3.2 Inputs and outputs

- **Now.** The verifier holds `c_i = v_i·g_1 + r_i·h` (and `c_age,i`), with no identity.
  It also holds a second list `c_scalar_i` for the sum, which nothing links to `c_i`.
- **PDF.**
  - Every commitment carries the user's identity: `c_i = Com(id, v_i; r_i)` and
    `c_age,i = Com(id, age_i; ra_i)`.
  - The prover also holds the opening of `c_ref`. The verifier holds `c_ref`,
    signed by the KYC issuer.
- **New accept condition (0):** every `c_i` (and in B+ every `c_age,i`) carries
  `c_ref`'s identity.
- **Condition (2) reworded:** "the *hidden* sum in `c_ST` matches the product of the
  shuffled commitments", since `S^T` is no longer sent.
- **What it means in his code:** the separate `c_scalar_i` list disappears. The sum
  is taken over the shuffled IBC ledger itself.

### 3.3 Stage 0 (new): identity binding

| | |
|---|---|
| Prover | `π0 ← Π.MIDEq(pp, (c_ref, c_1..c_N), ctx = (round_id, 0, value, 0))`. In B+ also `π0_age ← Π.MIDEq(pp, (c_ref, c_age,1..c_age,N), ctx = (round_id, 0, age, 0))`. |
| Verifier | Reject the round if either proof fails. |
| Cost | 96 bytes per vector, the same for any N. |

- **Why.** It replaces the unverified assumption "these are the user's
  transactions". The age vector gets its own proof, so nobody can borrow an age
  commitment from another account to make a transaction look old.
- **Why before the shuffle.** It must run on the inputs. The shuffle then carries
  the binding forward to the outputs, because re-randomization keeps the identity
  (IBC Lemma 1).

### 3.4 Stage 1: verifiable shuffle

| | Now | PDF |
|---|---|---|
| Re-randomize | `c'_i = c_π(i) + ρ_i·h` | `c'_i = IBC.ReRand(pp, c_π(i), ρ_i) = c_π(i) · g_ran^ρ_i` |
| Challenges `x, y, z` | function parameters (interactive) | squeezed from the shared transcript (Fiat-Shamir) |
| Openings | not tracked | prover keeps `r'_i = r_π(i) + ρ_i`, because Stages 2–3 prove things about the outputs |

- **Why.** IBC Lemma 1 (identity and value are kept) and Lemma 2 (outputs can't be
  linked to inputs) then apply word for word. With Fiat-Shamir, every later proof
  is tied to this shuffle.
- **The shuffle argument itself is untouched.**

**Correction 1: the order of challenges (new).** The PDF (§5 table) says Azka's
arguments stay "unchanged, they only receive challenges from the shared
transcript". That can't be done soundly. Fiat-Shamir is only sound when each
challenge is drawn **after** the prover message it answers:

```
x  after c_A_rows          y, z  after c_B_rows
each inner challenge after that sub-argument's own first message:
  ZeroArgument x, Hadamard fold/bilinear, SingleValue x, MultiExp x,
  MultNnpGate γ, CommitmentRefresh β
```

Today each sub-argument builds its first message and its answer in one call, with
the challenge passed in. A caller therefore can't draw a challenge between the two
steps; drawing it beforehand lets a cheating prover see it before committing. Each
of these needs a small change: take a challenge source or transcript and draw from
it at the protocol's own challenge point.

- `ZeroArgument`, `HadamardProductArgument`, `SingleValueProductArgument`,
  `ProductArgumentPure`, `MultiExpArgumentSqrt`, `ShuffleConsistencyArgumentSqrt`;
- `MultNnpGate`, `CommitmentRefresh`, `ChainInit`, `VerifyRangesStep`.

The current interactive functions can stay as thin wrappers, so his existing tests
keep passing.

**Correction 2 (B+ only): shuffle values and ages together.** See 3.5,
correction (a).

### 3.5 Stage 2 (B+ only): verified expiry

**Now.** `ExpiryUpdateArgument`:
- a fresh `π'` puts the target in the last slot, and value and age share one `c_B`;
- `c_δ = −v_k`, and `c_new_balance = Com(0; r_new)` with **`r_new` revealed**;
- two `ValueSwitchGate`s (value, age) move between generator sets;
- a `MultNnpGate` proves `age − 12 >= 0`.

**PDF steps (§3.2 lines 9–22):**

1. Choose a secret target `k` with `age_k >= T` (T = 12 months), and `π'` with `π'(N) = k`.
2. `c'', c''_age ← shuffle + IBC.ReRand of (c', c_age)` with `π'`.
3. `c_δ ← Com(id, −v_k; r_δ)`, `c_new ← Com(id, 0; r_new)`.
4. `c~_age = g_val^age_k · g_ran^r~`, a two-generator copy of slot N's age, and
   `π_br ← Π.VEq(c''_age,N, c~_age)` with `ctx = (round_id, 2, N)` (Lemma 4).
5. `π_sw, π_agesw ← ValueSwitchGate`; `π_age ← MultNnpGate` over `c~_age`: `age_k − T >= 0`.
6. `π2 ← ExpiryUpdateArgument`, with `x2, y2, z2` from the transcript.
7. `π_tx ← Π.TxVer(c_ref, c_new, v' = 0)` with `ctx = (round_id, 2, N)`. This
   **replaces** the check `c_new == h^r_new`.

**Why.** `c_new` is created in the middle of the round, after Stage 0, so this is
the only place its identity can be bound. Π.TxVer also stops `r_new` from being
revealed.

**Corrections:**

- **(a) Keep values and ages aligned (new).**
  - **The bug.** The PDF's Stage 1 shuffles only `c`. Stage 2 then shuffles `c'`
    (already in `π` order) together with `c_age` (still in the original order),
    using one `π'`. Slot N would hold one transaction's value and **another
    transaction's age**.
  - **The fix.** In B+, Stage 1 shuffles `c` and `c_age` together under one `π`:
    one permutation argument, then one consistency argument per vector against the
    same `c_B`. This is the pattern `ExpiryUpdateArgument` already uses inside
    Stage 2.
  - **Azka's current demo** hits the same problem. It works around it by reordering
    the age commitments with `π1` without re-randomizing them
    ([full_pipeline_demo.rs:335-337](../../identity-binding-commitment/examples/full_pipeline_demo.rs#L335-L337)).
    The verifier receives that reordered list, can match it point for point against
    the original `c_age`, and so **learns `π1`**.
- **(b) `c_δ` must carry identity 0** (review issue 2, F6). With `Com(id, −v_k)`,
  `c''_N · c_δ` carries `2·id`, and an honest prover's proof fails. Use
  `c_δ = Com(0, −v_k; r_δ)`.
- **(c) `ExpiryUpdateArgument` can't stay "unchanged"** (review issue 4, F7,
  answered from the code):
  - `π_sw`, `π_agesw` and `π_age` already are sub-proofs **inside** `π2` (fields
    `switch_proof`, `age_switch_proof`, `age_proof`, checked in
    `ExpiryUpdateArgument::verify`). That is F7's option (b).
  - **`r_new` is revealed inside `π2` itself.** It is a public field
    (`r_new_balance`), and the check sits at
    [expiry_update_argument.rs:367](../../identity-binding-commitment/src/oblivious_update/expiry_update_argument.rs#L367).
    Deleting the line from the pseudocode doesn't stop the leak.
  - `ValueSwitchGate` proves `P = v·g + r·h`. On IBC commitments the extra
    `id·g_iden` term means an honest prover can't complete it. Once everything uses
    one generator set it isn't needed: the age link becomes `π_br`, and the value
    link (if kept) becomes **Π.FullEq(c''_N · c_δ, c_new)**, which proves the same
    identity and value.
- **(d) The `c_δ` link adds no security (new).** `c_δ` is the prover's free choice,
  so a link between `c''_N · c_δ` and `c_new` holds for **any** `c_new`. The real
  guarantees in Stage 2 come from:
  - **Π.TxVer:** `c_new` is the user's and holds 0;
  - **Π.VEq + MultNnpGate on slot N's age:** the removed transaction is at least
    T months old;
  - **Stage 3:** it sums `c_new` in place of slot N.

  Keep `c_δ` if the update should be on record, but don't count it in the
  soundness argument (Theorem 7).

### 3.6 Stage 3: hidden sum

- **Now.** The prover computes `(S^T, r_sum)`. The verifier adds up the separate
  `c_scalar_i` list:
  - in Alur A, the original list;
  - in Alur B, with entries replaced at the expired transactions' **original**
    indices, which a real verifier doesn't know.

  Then it checks `step.c_xt == c_S^T`.
- **PDF.**

  ```
  prover:    c_ST = S^T·g_val + r_s·g_ran            fresh r_s; S^T stays secret
             π_sum ← Π.VEq(c_sum, c_ST), witness (N·id, r_sum − r_s), ctx = (round_id, 3, 0)
  verifier:  c_sum = Σ_j c'_j                         (A+)
             c_sum = Σ_{j<N} c''_j + c_new             (B+: slot N replaced by c_new)
             check π_sum
  ```

- **Why.**
  - The verifier computes `c_sum` itself from public commitments (Lemma 5), so the
    prover can't pick it.
  - The `N·id·g_iden` term that a two-generator range proof can't handle is
    absorbed into the Π.VEq witness. This is the second use of the bridge.
  - In B+, slot N is a **public** position, so the verifier can replace it without
    knowing which transaction it was.
- **Note (new).** The PDF's "old" column says Azka sends `S^T` and `r_sum` openly.
  That describes his *pseudocode*. His *code* already sends only a commitment
  (`VerifyRangesStep` carries `c_xt`, not `x_t`). For the code, the change that
  matters is **which** commitments get summed: the shuffled IBC ledger, not a
  separate list.

### 3.7 Stage 4: threshold check (Persephone)

- **PDF.** `proof_step ← VerifyRangesStep.Prove` over `c_ST` with opening
  `(S^T, r_s)`; the verifier calls `Verify(proof_step, c_ST)`. Persephone itself is
  unchanged.
- **What it means in his code.** With `ScalarCommitParams = (g_val, g_ran)`,
  passing `r_xt = r_s` makes `step.c_xt` equal to `c_ST`. The verifier checks that
  equality, then runs `step.verify`.
- **Caution on parameters (new).**
  - Azka's `demo_scale` parameters use challenges up to 2^16 and 40-bit masks.
  - That is sound enough interactively, because the prover can't retry. Under
    Fiat-Shamir a cheating prover can recompute until a challenge suits it: about
    2^16 tries per gate. That gives roughly **16-bit** soundness for Stage 4, not
    128-bit.
  - A real security claim needs the paper's λ-based parameter sizes, which don't
    fit in `u64`.

### 3.8 Final decision and proof size

```
Alur A+:  accept iff  b0 ∧ b1 ∧ b_sum ∧ b2
Alur B+:  accept iff  b0 ∧ b0_age ∧ b1 ∧ b3 ∧ b_br ∧ b_tx ∧ b_sum ∧ b2
```

In B+ the age gate result (`b_age`) must be part of the check too: either inside
`b3` (F7 option b) or listed on its own (option a). A proof nobody verifies proves
nothing.

| IBC proofs added | A+ | B+ |
|---|---|---|
| Π.MIDEq `π0` | 96 B | 96 B |
| Π.MIDEq `π0_age` | — | 96 B |
| Π.VEq `π_br` (age bridge) | — | 96 B |
| Π.TxVer `π_tx` | — | 192 B |
| Π.VEq `π_sum` | 96 B | 96 B |
| **Total** | **192 B** | **576 B** (+64 B if the `c_δ` link is kept as a Π.FullEq) |

This comes on top of Azka's existing proofs (shuffle, Persephone, age gate).

---

## 4. The two flows after the changes

With the corrections from section 3 applied. `tr` is one Merlin transcript per round,
started as `("IBC-SW/v1", pp, round_id, c_ref, N, B)`. Every IBC proof's `ctx.prev`
is squeezed from `tr`, and every proof is absorbed back into `tr` after it is made.

### Alur A+ (Stage 0 → 1 → 3 → 4)

```
     PayPay (prover)                                  Alipay+ (verifier)
 1   c_i = Com(id, v_i; r_i)              -- c_1..N -->
 2   π0 ← Π.MIDEq(c_ref, c_1..N)          -- π0 ----->  b0 ← verify; reject if not
 3   choose π, ρ_i; c'_i = ReRand(c_π(i), ρ_i)
     c_A → x; c_B → y, z; product + consistency arguments
                                          -- c', π1 ->  b1 ← verify; reject if not
 4   S^T = Σ v_i, r_sum = Σ r'_i (secret)
     c_ST = S^T·g_val + r_s·g_ran
     π_sum ← Π.VEq(Σ c'_j, c_ST)          -- c_ST, π_sum ->  c_sum = Σ c'_j (itself)
                                                      b_sum ← verify; reject if not
 5   ChainInit([0, B]); VerifyRangesStep(c_ST; S^T, r_s)
                                          -- proofs -->  b2 ← verify, with step.c_xt == c_ST
                                                      accept iff b0 ∧ b1 ∧ b_sum ∧ b2
```

### Alur B+ (Stage 0 → 1 → 2 → 3 → 4)

```
     PayPay (prover)                                  Alipay+ (verifier)
 1   c_i, c_age,i (both carry id)         -- c, c_age -->
 2   π0, π0_age ← Π.MIDEq per vector      -- π0, π0_age ->  b0 ∧ b0_age
 3   ONE π for both vectors: (c', c'_age) ← ReRand(·_π(i))
                                          -- c', c'_age, π1 ->  b1
 4   choose k with age_k >= T; π' with π'(N) = position of k
     (c'', c''_age) ← ReRand(·_π'(i))     -- c'', c''_age, π2 ->  b3
     c_new = Com(id, 0; r_new)
     c~_age = age_k·g_val + r~·g_ran
     π_br  ← Π.VEq(c''_age,N, c~_age)                 b_br
     π_age ← MultNnpGate(age_k − T >= 0 on c~_age)    b_age
     π_tx  ← Π.TxVer(c_ref, c_new, 0)     -- c_new, c~_age, proofs ->  b_tx
     (optional: c_δ = Com(0, −v_k; r_δ), π_link ← Π.FullEq(c''_N + c_δ, c_new))
 5   S^T = Σ_{j≠k} v_j
     π_sum ← Π.VEq(Σ_{j<N} c''_j + c_new, c_ST)  -- c_ST, π_sum ->  b_sum
 6   Persephone on c_ST                   -- proofs -->  b2
                                                      accept iff all of the above
```

What the verifier learns: the round belongs to the owner of `c_ref`, and it
satisfies the threshold. It does **not** learn `id`, any value or age, `S^T`,
which transaction expired (`k`), or which input became which output (PDF
Theorem 8).

---

## 5. What this fixes in the current code

Against the limitations listed in [current-implementation.md §10](current-implementation.md#10-known-limitations-of-the-current-code):

| # | Limitation today | After integration |
|---|---|---|
| 1 | No Fiat-Shamir | **Fixed**, provided correction 1 (challenge order, §3.4) |
| 2 | The shuffled data is not what gets summed | **Fixed**: Stage 3 sums the shuffled IBC ledger (§3.6) |
| 3 | The Stage 3 verifier uses secret indices | **Fixed**: slot N is a public position |
| 4 | Multiple expiries are not chained | **Not fixed**: B+ expires exactly one transaction per round |
| 5 | Age is whatever PayPay committed | **Partly**: Π.MIDEq stops borrowing another user's age; the age value itself is still assumed honest (review assumption A2) |
| 6 | `r_new` is revealed inside the expiry proof | **Fixed only if** `ExpiryUpdateArgument` is changed (§3.5 correction c) |
| 7 | No identity anywhere | **Fixed**: Stage 0 + Π.TxVer |
| 8 | One `h` for two jobs | Must become `h := g_ran` (§3.1) |
| — | Age reordering reveals `π1` (new, §3.5 a) | **Fixed** by shuffling values and ages together |

---

## 6. Corrections to apply to the PDF

| # | PDF location | Problem | Fix | Source |
|---|---|---|---|---|
| 1 | p. 4 | IBC proofs asked to take a shared transcript | `ctx.prev` instead; β stays inside each proof | review issue 1 |
| 2 | p. 7, 11 | `c_δ = Com(id, −v_k)` doubles the identity | `c_δ = Com(0, −v_k; r_δ)` | review issue 2 |
| 3 | p. 10, 11 | Prover picks which transactions and ages go in; amounts could be "negative" (`p − x`) | State assumptions A1–A3 (authenticated inputs, pairs issued together, amounts range-checked at issuance) | review issues 3, 8 |
| 4 | p. 7, 11 | Stage 2 arguments marked "unchanged"; `π_sw`, `π_agesw`, `π_age` never verified | §3.5 (c): they live inside `π2`; `ExpiryUpdateArgument` must change | review issue 4 + code |
| 5 | p. 3, 5, 13 | Discrete-log assumption only covers IBC's three generators | Derive the shuffle and range-proof keys from IBC labels | review issue 5 |
| 6 | p. 1, 13 | Theorem 7 lacks "with valid openings"; Π.VEq alone doesn't force `c~` to be two-generator | Add the phrase; the two-generator proof run on `c~` forces it | review issue 6 |
| 7 | p. 1, 4, 13 | Cites the 12 Sep draft | Cite the current spec | review issue 7 |
| 8 | p. 3, 6 | `slot` reused for the age vector, byte widths missing | 78-byte `RoundCtx` with a `vector` field | review issue 9 |
| 9 | various | Blank pages, struck-out line in the "clean" version, numbering slips | Editorial | review issue 10 |
| 10 | p. 11 | **B+ pairs one transaction's value with another's age** | Stage 1 shuffles values and ages under one `π` | **new** (§3.5 a) |
| 11 | p. 14 | "Unchanged, only receives challenges" can't be sound | Each sub-argument draws its challenge after its own first message | **new** (§3.4) |
| 12 | p. 5 | Doesn't say which of Azka's `h` becomes `g_ran` | The shuffle's `h` must be `g_ran` (it is also the re-randomization generator) | **new** (§3.1) |
| 13 | p. 7, 11, 13 | The `c_δ` link is counted as a security check | It holds for any `c_new`; Theorem 7 must rest on Π.TxVer and the age proofs | **new** (§3.5 d) |
| 14 | p. 8 | "Old" column says `S^T` is sent openly | True for the pseudocode, not the code; for the code the change is *which* commitments are summed | **new** (§3.6) |
| 15 | p. 13 | Theorem 7 assumes Persephone is sound | With `demo_scale` parameters under Fiat-Shamir it gives ~16-bit soundness | **new** (§3.7) |

---

## 7. Still open after integration

- **One expiry per round.** B+ zeroes exactly one transaction. Expiring K
  transactions needs K rounds, each starting from the previous round's output, or a
  multi-slot version of Stage 2.
- **Where the inputs come from** (review assumptions A1–A3):
  - `c_1..c_N` come from an authenticated source, not from the prover;
  - each `(c_i, c_age,i)` pair was issued together, and the age comes from a signed
    timestamp;
  - every amount was range-checked when it was issued.
- **Ages don't advance.** An age is a committed number. Nothing updates it as
  months pass.
- **Persephone parameters** need λ-based sizing for a real security claim (§3.7).
- **Theorems 7 and 8** (PDF §4) are Azka's to write, reviewed with the NTU team.
  They must include corrections 6, 11, 13 and 15.

---

## 8. Work order and status

The PDF's suggested order (§5), with the status today:

| Step | Who | What | Status |
|---|---|---|---|
| 1 | Kresna | Release `pp.json`, the `ctx` format, and the transcript interface | **Done** in `dev/ibc` (6 Oct). The transcript request is answered with `ctx.prev` (K4). |
| 2 | Azka | Switch `(g, h)` and the commitment type; re-run the shuffle and range proof without IBC proofs to check nothing broke | Not started |
| 3 | Azka | Add Stage 0 and the new Stage 3 → Alur A+ | Not started |
| 4 | Azka | Add the bridge and Π.TxVer in Stage 2 → Alur B+, with corrections (a)–(d) of §3.5 | Not started |
| 5 | Both | Write Theorems 7 and 8 together, review with NTU | Not started |

Who owns what (PDF §5):

| Component | Owner |
|---|---|
| `IBC.Setup`, `Com`, `ReRand` | Kresna (Azka imports, doesn't re-implement) |
| Π.MIDEq (Stage 0), Π.VEq + Lemmas 4–5 (Stages 2–3), Π.TxVer (Stage 2) | Kresna |
| `ctx` format and transcript binding | Kresna defines, Azka uses |
| ShuffleArgument, ExpiryUpdateArgument, MultNnpGate, ChainInit, VerifyRangesStep | Azka |
| Alur A+ / B+ and Theorems 7–8 | Azka (his main contribution: the composition and its security analysis) |
| End-to-end evaluation | Both: Azka measures each round against N; Kresna reports the IBC parts from the same runs |
