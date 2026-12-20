# Why the verifiable shuffle and sliding-window compliance exist

What Azka's work package is **for**, read from the source documents. For **how**
the code works today, see [current-implementation.md](current-implementation.md).
This file only answers **why** each part is there.

| | |
|---|---|
| Work package | Integrated Verifiable Shuffle and Sliding-Window Compliance (PIC: Azka) |
| Relation to IBC | Built on top of Kresna's Identity-Binding Commitment. Context for the integration only; not part of Kresna's thesis scope |
| Sources | Formal paper `Verifiable_Two_Way_Private_Information_Retrieval.pdf` §I–II; `Scope Paper Cross Border Payment.pdf` pp. 3–5; `RTM Cross Border Payment - Sheet1.pdf` (Azka's rows); slide deck `Identity Binding Commitment.pdf` pp. 8–12; Azka's `papers/brief/Verifiable Shuffle and Sliding Window Compliance.pdf`; `Integrasi_IBC_Shuffle_Azka_Kresna-2.pdf` §0; [`../docs/IBC_Basic_Advanced.docx`](../docs/IBC_Basic_Advanced.docx) §C; [`../docs/integration-fix.docx`](../docs/integration-fix.docx) §4.4 |

The first four sources live in `TA/papers/`. Azka's PDF and the integration PDF
live in `TA/dev/identity-binding-commitment/` (branch `azka`).

---

## Contents

1. [Short answer](#1-short-answer)
2. [The problem, in the formal paper's terms](#2-the-problem-in-the-formal-papers-terms)
3. [What IBC already covers, and what is left](#3-what-ibc-already-covers-and-what-is-left)
4. [Each component and its purpose](#4-each-component-and-its-purpose)
5. [How the parts answer the paper's requirements](#5-how-the-parts-answer-the-papers-requirements)
6. [How it fits with IBC: three privacy layers](#6-how-it-fits-with-ibc-three-privacy-layers)
7. [Where the purpose stops](#7-where-the-purpose-stops)
8. [Purpose vs. what Azka's code does today](#8-purpose-vs-what-azkas-code-does-today)

---

## 1. Short answer

Before Alipay+ approves a new payment, it has to check one rule: the user's total
spending over the **last 12 months**, plus the new payment, must stay under a
public limit `τ`. PayPay holds the user's transaction history, so PayPay is the
one who runs that check.

Azka's layer lets PayPay **prove** it ran the check honestly, over the right
transactions, while Alipay+ learns only **pass or fail**. Alipay+ does not learn
the amounts, the total, the order of the payments, or which old payments dropped
out of the window.

---

## 2. The problem, in the formal paper's terms

Running example: a Japanese tourist pays a merchant in Singapore. Alipay+ is the
client and verifier; PayPay is the server and prover.

The formal paper (§I) states the rule like this:

```
S^(T,0) = the requester's past transactions newer than T
S^(T)   = S^(T,0) ∪ {v}            v = amount of the new payment
approve  iff  f(S^(T)) = 0         T = 1 year; f checks that the total of S^(T) <= τ
```

It then lists what each side needs from the other. Both sides have a
requirement, which is where "two-way" in the paper's title comes from.

| Side | Requirement (paper §I) | Plain meaning |
|---|---|---|
| Alipay+ (client) | **C1.** Proof that `S_T^(gid)` was generated correctly from `S` | PayPay used the right transactions: the user's own, inside the window, none left out or altered |
| Alipay+ (client) | **C2.** Proof that `y = f(S_T^(gid) ∪ {v})` was computed correctly | The total and the comparison with `τ` are right |
| PayPay / user (server) | **S1.** The client learns nothing about the group ID beyond `y`, and cannot tell whether any record is in the user's window set | Alipay+ sees the verdict, not the history |
| PayPay / user (server) | **S2.** The client does not hold `c_gid`, only a random string the server uses to find it | Alipay+ never holds the user's identity |

C1 and C2 exist because Alipay+ does not trust PayPay's computation. PayPay is
trusted to **store** the history, not to **compute** on it honestly. Without
proofs, PayPay could approve a payment it should reject, for example by quietly
leaving a large old payment out of the total.

### Why the check runs over a window

The policy is anti-money-laundering. Azka's PDF (p. 1, step 4) names the threat:
**structuring / smurfing**, splitting a large amount into many small payments so
that no single payment looks suspicious. A check on each payment alone can't
catch that. A check on the **cumulative** amount over a period can. The slide
deck (p. 10) gives the example: a 1-year window, and the total inside it must
stay below 20 000.

The window **rolls**: it always means "the last 12 months from now", not a fixed
calendar year. A small illustration of why that matters (my example, not from
the sources):

```
fixed calendar year:  spend τ on 20 Dec, spend τ again on 5 Jan
                      -> each year's counter shows τ, both checks pass,
                         yet 2τ moved in 16 days
rolling 12 months:    on 5 Jan the window still holds the 20 Dec payment
                      -> total = 2τ, rejected
```

`TA/analysis/prior-art-novelty.md` notes that the closest prior systems
(Garman–Green–Miers 2016, Platypus 2022) use **fixed** epochs. The rolling
window is listed there as one of the parts of the project that may be new.

---

## 3. What IBC already covers, and what is left

Kresna's IBC answers questions about **single commitments**:

- Whose is it? `Π.IDEq` / `Π.MIDEq` prove that commitments carry the same identity.
- What value is inside? `Π.VVer` / `Π.TxVer` prove that a commitment holds a stated value.

The Scope Paper (p. 3) says Azka's simulation focuses on "the layer of stateful
privacy-preserving compliance" and assumes the commitment primitive already
exists from the first paper. "Stateful" is the key word. IBC does not handle:

1. a **list** of commitments that changes every round, as new payments arrive and old ones age out;
2. the **positions** in that list, which leak information whenever they change;
3. **adding up** the list and comparing the total with `τ` without opening it.

Point 2 is easy to miss. Suppose PayPay kept the user's commitments in a fixed
list and, every month, zeroed the entries older than 12 months. Every commitment
still hides its amount. But Alipay+ would see "slot 3 changed in March" and
learn that slot 3 was a March payment from last year. After a few months it
would have the user's payment calendar. Appending each new payment at the end
leaks the same thing from the other direction. Hiding the values is not enough;
the **structure** of the history leaks too.

Azka's layer answers these three points.

---

## 4. Each component and its purpose

The Scope Paper (p. 3) states four goals. A user's transaction history should:

1. have its structure disguised (*disamarkan strukturnya*);
2. be updatable without revealing which position changed;
3. be verified as compliant within a time window;
4. be usable for the compliance check without opening the raw history.

Each component below serves one or more of those goals. For each one: what it
does, why it exists, and what cheating it stops. That last part is why every
component has to be *verifiable*, not just performed.

### 4.1 Verifiable shuffle (goals 1 and 2)

**What it does.** PayPay reorders the user's commitments with a secret
permutation and re-randomizes each one, so every commitment looks brand new. It
proves the new list is the old list reordered, without revealing the order or
any value.

**Why it exists.** To cut the link between each commitment's old position and
its new one. Azka's PDF (p. 1, step 1) says the shuffle runs first "so that
nobody knows whether the commitment at the top is the expired one or not". After
a shuffle, an observer can't follow a commitment from one round to the next, so
it can't tell which one later changes or expires.

**What it stops.** A shuffle that is only *claimed* lets PayPay cheat: drop a
large payment, duplicate a small one, or swap in a different value. Each of
these lowers the total and turns a reject into an approve. The formal paper
(§II, item 2) states what the proof guarantees: for every `i`, `c_i` and
`c'_Π(i)` commit to the **same (value, id) pair**. Nothing is added, lost or
changed.

**What it does not hide.** Identity. That isn't its job, because the IBC
commitment already hides `id`. The integration PDF (§0, decision 3) says it
directly: the shuffle does not hide identity, and does not need to.

**What it makes possible.** Because the permutation is secret and fresh every
time, PayPay can choose it so that the entry it wants to update lands in a fixed
public slot. Nobody learns which original entry that was. Azka builds both the
oblivious update and the verified expiry on this trick
([current-implementation.md §5](current-implementation.md#5-stage-2-verified-expiry-alur-b-only)).

### 4.2 Oblivious state update (goal 2)

**What it does.** Adds a new payment to the history, or changes one entry,
without revealing which position changed.

**Why it exists.** Every approved payment changes the history. If Alipay+ could
see where the change happened, it would learn which entry is the newest, and
later which one is the oldest. That is the leak from §3 again.

**What it stops.** The formal paper (§II, item 3) defines the statement: every
other entry `c'_j` (`j ≠ i`) still commits to its old `(x_j, id_j)`, and the
changed entry commits to `(x_i + y, id_i)`. PayPay can't touch any other entry,
or change the target by a different amount than claimed. The paper says this
"may be achieved by ZK-SNARK"; Azka built it from the shuffle instead.

### 4.3 Sliding window and verified expiry (goals 3 and 4)

**What it does.** Keeps only the last 12 months of payments in the count. When a
payment ages out, its value leaves the total. The slide deck (p. 10) shows this
as a table: when a new January payment (TX-015) arrives, the two payments from
the previous January (TX-001, TX-002) become *Kedaluwarsa* (expired) and the
rest stay *Aktif*.

**The verified to-do list.** The formal paper (§II, item 4) describes it as "a
verified log of authorized actions to be done at a later date to perform an
oblivious verified update to allow for a sliding window". Put simply: each
payment's expiry is scheduled when the payment is made, and carried out later
through an oblivious update.

**Why expiry has to be verified.** If PayPay could expire any entry it liked, it
could expire a **recent** large payment and lower the total. So PayPay must
prove that the entry it removed really is at least 12 months old.

**Why expiry has to be oblivious.** If Alipay+ saw which entry expired, it would
learn when the user paid, a year earlier. Azka's PDF (p. 1, step 2) adds that
every commitment is refreshed during the update "so that nobody can tell which
ones really changed".

### 4.4 Compliance evaluation: hidden sum and threshold check (goal 4)

**What it does.** Two steps.

1. **Sum.** Combine the active commitments into one commitment to the total
   `S^T`. Commitments add up (they are *homomorphic*), so the verifier can
   compute this commitment itself from public data without opening any entry.
2. **Threshold check.** PayPay proves `0 <= S^T <= τ` on that commitment with a
   range proof (Persephone), without revealing `S^T`.

**Why it exists.** This step *is* the decision `f(S^(T)) = 0`, requirement C2.
Alipay+ learns one bit, pass or fail (Azka's PDF p. 1, step 4).

**Why the total stays hidden.** The integration PDF (§0, decision 2) explains:
if `S^T` were opened, Alipay+ could compare it with `τ` itself and the range
proof would be pointless. The total also reveals a lot about the user's
spending, which is exactly what requirement S1 protects.

---

## 5. How the parts answer the paper's requirements

| Requirement (§2) | Answered by | Owner |
|---|---|---|
| **C1.** the right transactions | every entry bound to the user (`Π.MIDEq`, the integration's Stage 0) + shuffle (nothing dropped or changed) + verified expiry (only old entries removed) | Kresna + Azka |
| **C2.** the right result | hidden sum + threshold range proof | Azka |
| **S1.** client learns only `y` | hiding of `id` and `v` (IBC) + shuffle and re-randomization + oblivious update and expiry + hidden total + zero-knowledge range proof | Kresna + Azka |
| **S2.** client holds no `c_gid` | `tid = Commit(uid)` plus PayPay's `tid → uid` table | Kresna (IBC) |

C1 is only partly covered. See [§7](#7-where-the-purpose-stops).

---

## 6. How it fits with IBC: three privacy layers

The integration PDF (§0) fixes two design decisions that explain why the two work
packages need each other.

**One round, one user.** All `N` commitments in a round belong to one registered
user, anchored by a registration commitment `c_ref`. The limit `τ` applies **per
user, per window**. "The total is below `τ`" only means something if the
verifier knows all `N` entries belong to the same person. Otherwise PayPay could
mix in another user's small payments, or leave out this user's large ones.
`Π.MIDEq` from IBC supplies that guarantee.

**Three separate privacy layers**, each from a different part:

| Layer | What it hides or proves | From |
|---|---|---|
| IBC commitment | hides `id` and `v` inside each entry | Kresna |
| Shuffle + re-randomization | hides which output came from which input: order, position, which entry changed or expired | Azka |
| `Π.MIDEq` / `Π.TxVer` | proves, to the authorized verifier only, that every entry belongs to the owner of `c_ref` | Kresna |

The third layer has a cost both theses must state (`IBC_Basic_Advanced.docx`
§C.4). An identity-equality proof over the shuffle's outputs reveals that those
outputs belong to one person. If that proof were published, the shuffle's
unlinkability would be gone for those entries. So equality proofs are
**selective disclosure** to the compliance verifier, never public data.

---

## 7. Where the purpose stops

These limits come from the sources, not from the current code.

- **Finding the user's records privately is not part of it.** A round starts
  with the user's `N` commitments already chosen. How PayPay picks them out of
  its full database without revealing the link (the retrieval half of "two-way
  PIR") is still open. See `TA/analysis/implementation-readiness.md` ("Client-side
  group-ID privacy during retrieval") and `integration-fix.docx` §4.4, last
  paragraph.
- **Completeness is assumed, not proven.** `integration-fix.docx` §4.4 lists
  attacks the proofs alone don't stop, and the assumption that covers each one:
  - **A1.** PayPay leaves a large payment out of the round. Covered only if
    Alipay+ takes `c_1..c_N` from an authenticated ledger rather than from PayPay.
  - **A2.** PayPay pairs a recent large payment with an old payment's age, so it
    "expires" early. Covered only if each (value, age) pair was signed together
    at payment time, with the age derived from a signed timestamp.
  - **A3.** A "negative" amount (`p − x`, which behaves like `−x`) pulls the
    total down. Covered only if every amount was range-checked when issued.
- **Out of scope by design** (Scope Paper p. 5): real bank settlement, dynamic
  FX, complex AML risk scoring, a full multi-server PIR network, device or wallet
  security.
- **Not in Kresna's thesis.** The IBC proposal must not discuss the shuffle or
  the sliding window. This file is context for the integration, not proposal
  material.

---

## 8. Purpose vs. what Azka's code does today

Code on the `azka` branch, commit `f97211a`. Details and line references are in
[current-implementation.md §10](current-implementation.md#10-known-limitations-of-the-current-code).

| Component | Purpose (§4) | Today | Match? |
|---|---|---|---|
| Verifiable shuffle | Same pairs, new order, unlinkable across rounds | The shuffle argument proves the right statement (Bayer–Groth 2012). But Stage 3 sums a separate list `c_scalar_i` that is never shuffled and stays the same every round, and in Alur A the shuffle output is thrown away. The data that actually gets summed stays linkable, which defeats the shuffle's purpose | Partial |
| Oblivious state update | Add a new payment at a hidden position | `ObliviousUpdateArgument` exists, but the pipeline doesn't use it. Adding a new payment to the history isn't implemented | No |
| Sliding window | Count only the last 12 months, measured from `T` | Each entry carries an age in months that PayPay commits to itself. The age isn't derived from a timestamp or from `T` | Partial |
| Verified expiry | Remove only truly old entries, without revealing which | Proves age >= 12 and zeroes one hidden slot. But `r_new` is revealed, several expiries are separate proofs that aren't chained, and Stage 3 finds expired entries by their original index, which a real verifier wouldn't know | Partial |
| Hidden sum + threshold | Verdict only, total hidden | `S^T` is never sent, and `c_xt == c_S^T` is checked. But every challenge is a fixed or caller-supplied number (no Fiat-Shamir), so the proofs show correctness for an honest prover, not soundness | Partial |
| One round, one user | All `N` entries proven to be the user's | No commitment carries an identity, so nothing shows the entries belong to one user | No |

The integration design (`Integrasi_IBC_Shuffle_Azka_Kresna-2.pdf`, corrected by
[`../docs/integration-fix.docx`](../docs/integration-fix.docx)) closes the
identity, Fiat-Shamir and "sum the shuffled data" gaps through Alur A+ and B+.
It leaves the chaining of several expiries and adding new payments open, and
covers the source of the age value only by assumption A2.
