# Compliance: verifiable shuffle and sliding-window limit check over IBC

A Rust implementation of step 5 of the cross-border payment flow described in the
[repository README](../README.md), together with the round that runs it. It builds
on the `ibc` crate (the identity-binding commitments and proofs in [../src](../src))
without changing it.

> **Research prototype.** It exists to show that the protocol is correct and to
> measure what it costs. It has not been audited and should not be used to move
> real money.

The protocol is specified as pseudocode: one round as protocols G0–G10, the shuffle
as S1–S6. Function comments name the step they implement, for example `G6 step 15`.

---

## What one round checks

A user pays abroad. The verifier of that country (say Alipay+ in Singapore) asks
the wallet provider (PayPay) whether the user's spending over the last `T` days,
this payment included, stays under the verifier's limit `B`. PayPay answers with
one package; the verifier checks it and approves or rejects. The verifier never
sees who the user is, what the earlier payments were, or the total.

Every transaction is a pair of commitments: `c = id·g_iden + v·g_val + r·g_ran`
(owner and amount, Kresna's IBC) and `d = t·g_val + s·g_ran` (the day, no identity).

| The verifier is convinced that | By |
|---|---|
| The history is the latest one a verifier approved, nothing left out or rolled back | A state token (Ed25519 over the list) and a nullifier recorded once in a shared set |
| A first payment is not a second start for someone already registered | A registration tag `id·g_tag` and a two-clause proof (Π.Tag) |
| Every old and domestic record belongs to the payer | Π.MIDEq over `tid` and the records |
| This payment is for `v`, by the payer, dated today | Π.TxVer for `c_tx`, Π.FullEq for `d_tx` |
| No domestic amount is negative | Π.VEq to a two-basis copy, then Bulletproofs (64 bit) |
| The output list is the input list shuffled, with amounts and days still paired | A Bayer–Groth shuffle argument over an `m × n` grid |
| Everything dropped had expired | Bulletproofs (16 bit) on `θ − 1 − t` for every record in the tail |
| The kept total `S` is at most `B` | Π.VEq from the summed front to `V_S`, then Bulletproofs on `S` and `B − S` |

The shuffle is what hides which records expired and where this payment sits in the
new list: the verifier only learns how many records were dropped.

---

## Project layout

```
src/
  params.rs        g_tag, the shuffle's commitment key, T, theta (window_start)
  hash.rs          H(label, ...) = SHA-256("compliance/v1/" || label || 0x00 || ...)
  ctx.rs           stage numbers and Kresna's RoundCtx with prev = stmt
  tag.rs           Π.Tag, the registration tag proof
  state_token.rs   state token, nullifier commitment, nullifier
  operator.rs      nullifier set and the signed registry of verifiers
  range.rs         Bulletproofs: tail expiry, amounts and S <= B
  shuffle/         S1-S6: argument, product, hadamard, zero, svp, multiexp
  request.rs       the verifier's signed request x
  package.rs       the package Phi and its statement stmt
  paypay.rs        the prover's side of a round
  verifier.rs      the verifier's side of a round
tests/story.rs     Singapore, Japan, Thailand, Singapore, and a year later
benches/           components.rs (one proof at a time), scaling.rs (by N and m)
examples/          breakdown.rs: where one round's time goes, step by step
                   compare.rs: every optimisation level side by side (src/level.rs)
                   ablation/: one parameter per experiment, one CSV row per run
scripts/           ablation_plot.py: medians of those CSVs and the figures
results/ablation/  the measured CSVs
```

## Running it

From this folder:

```bash
cargo test                                   # unit tests and the story
cargo bench                                  # about 15 minutes
cargo bench --features vartime-prover --bench scaling -- shuffle
                                             # the shuffle with a variable-time prover
cargo run --release --example breakdown -- 1000
                                             # one round at N = 1,000, step by step
cargo run --release --example compare -- 1000 10
                                             # one round at every optimisation
                                             # level, ending in a comparison table;
                                             # the history is saved under target/
                                             # and reused (--fresh rebuilds it)
cargo run --release --example ablation -- levels n=10,100,1000 runs=20
                                             # also: shuffle, expired, domestic,
                                             # period, throughput, correctness
python scripts/ablation_plot.py              # medians and figures from the CSVs
```

The prover's multi-scalar multiplications run in constant time by default, because
their scalars encode the secret permutation. The `vartime-prover` feature swaps in
the variable-time versions, only to measure what constant time costs. The `serde`
feature derives serialisation for the round's types and adds snapshot and restore
for PayPay and the verifier, for the backend application.

---

## Results

Measured on an Intel Core i7-13650HX laptop (14 cores, 20 threads), release build,
on AC power in the "Performance" power plan, on 2026-12-08 with
`examples/ablation`; medians. Timings run on one core, throughput on many. Other
applications were not all closed, and a second session of the same programs differed
by up to about 25% in time (proof sizes were identical). Every table runs the latest
level (`Level::B2`) unless it says otherwise. This is a different machine from the
one in the repository README, so the two sets of numbers should not be compared
directly. KB here is 1,024 bytes.

**Optimisation levels** (`src/level.rs`, `examples/compare.rs`). Each level adds one
optimisation to the one before it; every level stays in the code, so one run can
time them side by side. From B1 on a level changes the protocol, and prover and
verifier must then run the same one. One round at `N` = 1,000 (grid 16 × 63),
20 runs per level:

| Level | Adds | PayPay | vs Baseline | Verifier | Φ | Proofs |
|---|---|---|---|---|---|---|
| Baseline | | 458.7 ms | | 56.6 ms | 141.0 KB | 15.8 KB |
| A1 | Karatsuba for the diagonals of S6 | 268.4 ms | −41% | 56.6 ms | 141.0 KB | 15.8 KB |
| A2 | Precomputed table for `g_ran` when re-randomising | 233.3 ms | −49% | 57.2 ms | 141.0 KB | 15.8 KB |
| A3 | PayPay keeps its list compressed between rounds | 224.3 ms | −51% | 57.1 ms | 141.0 KB | 15.8 KB |
| B1 | Π.MIDEq over one old record as the list's representative | 215.2 ms | −53% | 42.9 ms | 141.0 KB | 15.8 KB |
| B2 | One S6 on the random combination `W = C + λ·D` | 178.8 ms | −61% | 42.0 ms | 140.0 KB | 14.8 KB |

At `N` = 10,000 (5 runs) PayPay goes from 4.56 s to 1.59 s and the verifier from
475 ms to 361 ms. A1–A3 change only the implementation; B1 and B2 change the
protocol, and their pseudocode and security argument are written out with it.

**One proof at a time** (`benches/components.rs`, an earlier session on 2026-11-23,
criterion medians; not directly comparable with the other tables):

| Component | Prove | Verify | Size |
|---|---|---|---|
| Π.Tag | 0.18 ms | 0.16 ms | 128 B |
| State token over 10 pairs (sign / check) | 0.11 ms | 0.13 ms | 100 B |
| Bulletproofs, 2 tail dates, 16 bit | 4.9 ms | 0.69 ms | 608 B |
| Bulletproofs, `S` and `B − S`, 64 bit | 17.1 ms | 1.8 ms | 736 B |
| Shuffle, `N` = 100 (10 × 10) | 18.2 ms | 7.0 ms | 4.1 KB |

**The shuffle alone**, by `N` and grid rows `m` (10 runs). The protocol uses
`m = min(16, ⌊√N⌋)`.

| `N` | `m` | Prove | Prove, variable time | Verify | Proof |
|---|---|---|---|---|---|
| 1,000 | 1 | 102 ms | 55 ms | 31 ms | 94.1 KB |
| 1,000 | 4 | 111 ms | 67 ms | 26 ms | 40.3 KB |
| 1,000 | 16 | 138 ms | 92 ms | 23 ms | 13.7 KB |
| 1,000 | 32 | 169 ms | 119 ms | 24 ms | 12.3 KB |
| 10,000 | 1 | 1.01 s | 0.49 s | 247 ms | 937.8 KB |
| 10,000 | 4 | 1.08 s | 0.54 s | 198 ms | 391.8 KB |
| 10,000 | 16 | 1.25 s | 0.68 s | 162 ms | 101.5 KB |
| 10,000 | 32 | 1.48 s | 0.90 s | 156 ms | 56.2 KB |

**A whole round** with `N` pairs: PayPay answering the request (G3–G5) and the
verifier checking and deciding (G6–G7). The package Φ includes the lists of
commitments the verifier needs; the proofs are the smaller part.

| `N` | PayPay | PayPay, variable time | Verifier | Φ | of which proofs |
|---|---|---|---|---|---|
| 10 | 19.6 ms | 19.9 ms | 4.2 ms | 4.2 KB | 2.8 KB |
| 100 | 37.6 ms | 33.4 ms | 9.7 ms | 17.9 KB | 5.3 KB |
| 1,000 | 178.8 ms | 138.6 ms | 42.0 ms | 140.0 KB | 14.8 KB |
| 10,000 | 1.59 s | not measured | 361 ms | 1,352.8 KB | 102.7 KB |

**Expired and domestic records** at `N` = 1,000, PayPay / verifier:

| `e` expired | time | | `k` new domestic | time |
|---|---|---|---|---|
| 0 | 177 / 42 ms | | 0 | 174 / 41 ms |
| 10 | 219 / 61 ms | | 10 | 288 / 67 ms |
| 100 | 555 / 204 ms | | 100 | 1.12 / 0.24 s |
| 500 | 1.59 / 0.65 s | | 999 | 8.27 / 1.81 s |

With one year of history judged under `T` = 30 or 90 days, 918 or 753 records leave
in a single round: 3.00 / 1.26 s and 2.96 / 1.23 s, against 0.17 / 0.04 s at
`T` = 365. This is the one-off cost of dropping them all at once, not the steady cost
of a short window.

**Throughput and latency** (many cores, one copy of the history per thread, no shared
nullifier set, no network):

| `N` | TPS, 1 thread | TPS, 16 threads | p50 latency, 1 / 16 threads |
|---|---|---|---|
| 100 | 24.5 | 155.2 | 0.04 / 0.10 s |
| 1,000 | 5.1 | 29.9 | 0.20 / 0.52 s |
| 10,000 | 0.56 | 3.21 | 1.74 / 4.90 s |

The thesis proposal aimed at more than 500 TPS and under 1 s at 10,000 transactions.
Neither is met on this machine.

**Correctness**, 300 random trials per case: no honest history rejected, and none of
ten kinds of attack accepted.

Where one round's time goes at `N` = 1,000 (`examples/breakdown.rs`, best of 5,
session of 2026-11-23):
PayPay 161 ms, of which the shuffle (S1–S6) 117 ms, with S6 on `W` 53 ms (109.7 ms
for the two lists before B2); re-randomising the `2N` outputs 21.6 ms with the
`g_ran` table (51.8 ms without); compressing every list 14.4 ms; Bulletproofs for
the amounts 13.4 ms. The verifier 36 ms, of which the shuffle check 19 ms and
compressing every list once 14.5 ms.

What the numbers say:

- Proof sizes match the formulas exactly: `32·(7m + 5n + 11)` bytes for the
  shuffle with `m ≥ 2` and `32·(3n + 11)` with one row (B2; before B2, with two
  separate multi-exponentiation arguments, `32·(9m + 5n + 11)` and `32·(3n + 13)`).
- Computing each diagonal of the multi-exponentiation argument as one multi-scalar
  multiplication, and then with Karatsuba, is what makes a 16-row grid affordable.
  The earlier √N-grid implementation, which multiplied point by point, took 48 s
  to prove at `N` = 10,000 on this machine (an earlier session); here it is 1.25 s
  in constant time and 0.68 s in variable time.
- Prover time grows with `m` and one row is always fastest, so `m` = 16 buys a
  smaller proof, not speed. At `N` = 10,000 `m` = 32 would save another 45 KB for
  224 ms, about 3% of Φ.
- Constant time costs the shuffle's prover 1.3–2.1 times, a whole round about 1.3
  times at `N` = 1,000. The verifier only handles public values, so its commitments
  always run in variable time.
- Expired and new domestic records are what make a round expensive, because each
  needs a range proof and Bulletproofs pads their number to a power of two.
- Each side compresses every point of a round once and hashes those bytes into
  stmt, the state tokens and the shuffle transcript. The one compression left on
  the verifier's side, about 14 ms at `N` = 1,000, stands in for reading Φ off the
  wire.
- At `N` = 1,000 the lists in Φ are 125 KB and the proofs 15 KB. As long as the
  verifier sees every commitment, which is what makes the shuffle hide anything,
  the message cannot be smaller than linear in `N`.

---

## Assumptions and known limits

- **Domestic payments are trusted.** PayPay reports its own domestic payments.
  Their amounts are proved non-negative, but nothing can force PayPay to report
  them. The limit on cross-border payments holds even if PayPay cheats; the limit
  including domestic payments holds if PayPay reports them honestly.
- **One person, one `id`.** PayPay issues KYC. The registration tag stops a second
  start for the same `id`, not a new `id` for the same person.
- **No collusion** between PayPay and a verifier, between verifiers, or between
  PayPay and the operator. The operator never deletes entries and lists only valid
  verifier keys.
- **What a verifier learns:** the amount and date of the payment it handles; the
  list length `N`, the number of expired records `e` and of new domestic records;
  which verifier signed the previous state token; the outcome.
- **The nullifier set is in memory** here. A deployment needs a database with a
  unique key, so that "record if absent" is atomic.
- **No formal proof yet** for the shuffle adapted from ElGamal ciphertexts to two
  lists of IBC commitments. The tests check every attack the design names.

## Built on

- **Kresna's `ibc` crate**: commitments, Π.MIDEq, Π.TxVer, Π.VEq, Π.FullEq,
  `RoundCtx`, `derive_generators`, the Merlin-based `Challenge`.
- **Bayer and Groth**, "Efficient Zero-Knowledge Argument for Correctness of a
  Shuffle", EUROCRYPT 2012, with the sub-arguments of its full version.
- **Bulletproofs** (Bünz et al., IEEE S&P 2018) through the
  [`bulletproofs`](https://crates.io/crates/bulletproofs/5.0.0) crate 5.0.0.
- **Chaum and Pedersen**, CRYPTO 1992, for the two-clause tag proof.
- **Ed25519** (RFC 8032) through [`ed25519-dalek`](https://crates.io/crates/ed25519-dalek/2.2.0) 2.2.0.
- **Nullifiers** as in Zerocash (ePrint 2014/349).
