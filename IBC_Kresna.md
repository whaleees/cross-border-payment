# Identity Binding Commitment Basic and Advanced Methods

## Scope

This document presents the Identity-Binding Commitment (IBC) contribution as one
self-contained method. It covers the commitment construction, its shared Sigma
proof engine, the Basic protocols, the Advanced protocols, batch verification,
the implementation structure, and the measured results.

The method is a research prototype for privacy-preserving transaction auditing.
It is not a complete payment or compliance system. Components outside the IBC
core, including transaction orchestration, state-token management, nullifiers,
shuffle arguments, and amount range proofs, are outside this document.

## 1 Method Overview

IBC binds a hidden identity and a transaction value inside one commitment. A
family of zero-knowledge proofs then allows a prover to demonstrate selected
relations between commitments without disclosing the identity, the value, or the
random blinding factor.

The Basic method provides two proofs:

- `Pi.IDEq`: two commitments contain the same identity.
- `Pi.VVer`: one commitment contains a publicly declared value.

The Advanced method retains the same commitment and public parameters and adds:

- `Pi.VEq`: two commitments contain the same hidden value.
- `Pi.FullEq`: two commitments contain the same identity and value.
- `Pi.TxVer`: a transaction matches a reference identity and a declared value in
  one inseparable proof.
- `Pi.MIDEq`: multiple commitments contain the same identity, using one
  constant-size proof.
- `BatchVer`: multiple proofs are checked with one multi-scalar multiplication.

All proof protocols use the same representation-proof pattern. Each protocol
constructs a public target `U` so that the exponent corresponding to the claimed
equality cancels. The prover then proves knowledge of the remaining exponents
over a selected set of bases.

| Protocol | Public target `U` | Bases | Witness |
|---|---|---|---|
| `Pi.IDEq` | `c0 - c1` | `g_val, g_ran` | `v0 - v1, r0 - r1` |
| `Pi.VVer` | `c - v_pub * g_val` | `g_iden, g_ran` | `id, r` |
| `Pi.VEq` | `c0 - c1` | `g_iden, g_ran` | `id0 - id1, r0 - r1` |
| `Pi.FullEq` | `c0 - c1` | `g_ran` | `r0 - r1` |
| `Pi.MIDEq` | weighted sum of `c1 - ci` | `g_val, g_ran` | weighted value and blinding differences |
| `Pi.TxVer` | identity and value targets | both base pairs | both corresponding witnesses |

The table uses additive notation, matching the Rust implementation. The formal
specification uses multiplicative notation; the two forms are equivalent.

## 2 Notation and Assumptions

Let `G` be a prime-order group of order `p`, and let `Z_p` be its scalar field.
The implementation instantiates `G` with ristretto255. Every compressed group
element and scalar occupies 32 bytes.

The public parameters are

```text
pp = (G, p, g_iden, g_val, g_ran, H)
```

where:

- `g_iden` binds the identity;
- `g_val` binds the transaction value;
- `g_ran` carries the random blinding factor; and
- `H` is implemented with Merlin transcripts and SHA-512-based derivation.

The following translation is used between the specification and implementation:

| Multiplicative specification | Additive implementation |
|---|---|
| `c0 / c1` | `c0 - c1` |
| `g^x` | `x * g` |
| `(c0 / c1)^beta` | `beta * (c0 - c1)` |
| `g_val^a * g_ran^b` | `a * g_val + b * g_ran` |
| `c * g_val^(-v_pub)` | `c - v_pub * g_val` |
| identity element `1` | `RistrettoPoint::identity()` |

### 2.1 Discrete Log Relation assumption

For independently and uniformly generated bases `g1, ..., gk`, no
probabilistic polynomial-time adversary can find scalars `a1, ..., ak`, not all
zero, such that

```text
a1*g1 + ... + ak*gk = 0.
```

This Discrete-Log Relation assumption is equivalent to the discrete-logarithm
assumption in the chosen prime-order group. It is what turns knowledge of a
representation over selected bases into the intended identity or value equality
claim.

### 2.2 Canonical transcript encoding

Every proof challenge is derived from:

```text
beta = H(domain, pp, complete public statement, ctx, first message)
```

All transcript inputs have a fixed order and canonical encoding. Each proof has a
distinct domain separator, and `ctx` is an explicit byte string that normally
contains the transaction, audit, or batch identifier. These requirements prevent
cross-protocol substitution, statement substitution, and replay in a different
context.

## 3 Public Parameter Generation

The three generators must not be selected by a party that could retain their
discrete-log relations. They are deterministically derived from public domain
strings:

```text
Setup(1^lambda):
    g_iden = HashToGroup("IBC/v1/gen/iden")
    g_val  = HashToGroup("IBC/v1/gen/val")
    g_ran  = HashToGroup("IBC/v1/gen/ran")

    abort if any generator is the identity
    abort if any two generators are equal

    return pp = (G, p, g_iden, g_val, g_ran, H)
```

Anyone can recompute and verify the parameters. The implementation performs the
identity and collision checks in release builds and exposes the three compressed
generator encodings as reproducible test vectors.

This setup rule is security-critical. If a malicious parameter generator knew,
for example, that `g_iden = k * g_val`, it could transform an identity difference
into a value exponent and produce an accepted identity-equality proof for unequal
identities.

## 4 Identity Binding Commitment

For identity scalar `id`, value scalar `v`, and uniform random scalar `r`, define

```text
Com(id, v; r) = id*g_iden + v*g_val + r*g_ran.
```

The algorithm returns the public commitment `c` and the private opening
`(id, v, r)`.

```text
Commit(pp, id, v):
    r <- Z_p
    c = id*g_iden + v*g_val + r*g_ran
    return (c, (id, v, r))
```

The random term makes the commitment perfectly hiding. Under the Discrete-Log
Relation assumption, the commitment is computationally binding: producing two
different openings for one commitment yields a non-trivial relation among the
three generators.

In the Rust prototype, identities are hashed to scalars, transaction values are
converted from `u64`, and a commitment is serialized as one 32-byte compressed
Ristretto point.

## 5 Shared Sigma Proof Engine

All IBC proofs are instances of an Okamoto representation proof. Given public
bases `B1, ..., Bk`, a public target

```text
U = w1*B1 + ... + wk*Bk,
```

and witness scalars `w1, ..., wk`, the prover executes:

```text
Prove:
    alpha_i <- Z_p for every i
    t        = sum_i alpha_i * B_i
    beta     = H(domain, pp, statement, ctx, t)
    z_i      = alpha_i + beta*w_i
    return pi = (t, z_1, ..., z_k)

Verify:
    beta = H(domain, pp, statement, ctx, t)
    accept iff sum_i z_i*B_i = t + beta*U
```

Completeness follows directly:

```text
sum_i z_i*B_i
  = sum_i (alpha_i + beta*w_i)*B_i
  = t + beta*sum_i w_i*B_i
  = t + beta*U.
```

Two accepting transcripts with the same `t` and distinct challenges `beta` and
`beta'` allow extraction of every witness:

```text
w_i = (z_i - z_i') / (beta - beta').
```

The interactive Sigma protocol therefore has knowledge error `1/p`. A simulator
can sample `beta` and the responses first, then compute

```text
t = sum_i z_i*B_i - beta*U,
```

which establishes honest-verifier zero knowledge. In the non-interactive
Fiat-Shamir form, the simulator programs the random oracle at the complete
transcript input. Against an adversary making `Q` oracle queries, the proof-of-
knowledge bound carries the corresponding `Q` factor; it must not be reported as
an unconditional `1/p` bound.

The implementation centralizes this behavior in `src/sigma.rs`. Protocol wrappers
provide the bases, witness, target, transcript domain, and public statement. The
verification path uses one variable-time multi-scalar multiplication rather than
several independent scalar multiplications.

## 6 Basic Method

### 6.1 Identity Equality Proof

Let

```text
c0 = id0*g_iden + v0*g_val + r0*g_ran
c1 = id1*g_iden + v1*g_val + r1*g_ran.
```

Subtracting the commitments gives

```text
c0 - c1
  = (id0-id1)*g_iden
  + (v0-v1)*g_val
  + (r0-r1)*g_ran.
```

When `id0 = id1`, the identity term cancels. The prover can therefore prove
knowledge of a representation of `c0 - c1` over `g_val` and `g_ran` without using
the identity scalar in the protocol.

The relation is

```text
R_IDEq = {
  ((c0, c1), (delta_v, delta_r)) :
  c0 - c1 = delta_v*g_val + delta_r*g_ran
}.
```

The relation must be defined on statement-witness pairs. Because the commitment
is perfectly hiding, equality of hidden identities is not an efficiently
observable property of the commitment pair alone.

#### Non-interactive protocol

```text
Pi.IDEq.Prove(pp, c0, c1, o0, o1, ctx):
    delta_v = v0 - v1
    delta_r = r0 - r1
    alpha_val, alpha_ran <- Z_p
    t = alpha_val*g_val + alpha_ran*g_ran
    beta = H("IBC/v1/IDEq", pp, c0, c1, ctx, t)
    z_val = alpha_val + beta*delta_v
    z_ran = alpha_ran + beta*delta_r
    return (t, z_val, z_ran)

Pi.IDEq.Verify(pp, c0, c1, ctx, pi):
    beta = H("IBC/v1/IDEq", pp, c0, c1, ctx, t)
    accept iff
        z_val*g_val + z_ran*g_ran
        = t + beta*(c0 - c1)
```

The proof consists of one point and two scalars, totaling 96 bytes.

#### Security statement

`Pi.IDEq` is complete, special sound for `R_IDEq`, and zero knowledge. Under the
Discrete-Log Relation assumption, a prover with valid openings for unequal
identities cannot produce an accepting proof except with negligible probability.
The last conclusion is computational and distinct from the unconditional
knowledge-extraction statement.

### 6.2 Public Value Verification Proof

The verifier knows a public value `v_pub` and wants assurance that commitment `c`
contains that value without learning `id` or `r`. Strip the public value from the
commitment:

```text
c - v_pub*g_val
  = id*g_iden + (v-v_pub)*g_val + r*g_ran.
```

When `v = v_pub`, the value term cancels, leaving a representation over
`g_iden` and `g_ran`.

The relation is

```text
R_VVer = {
  ((c, v_pub), (id, r)) :
  c - v_pub*g_val = id*g_iden + r*g_ran
}.
```

#### Non-interactive protocol

```text
Pi.VVer.Prove(pp, c, v_pub, opening, ctx):
    alpha_iden, alpha_ran <- Z_p
    t = alpha_iden*g_iden + alpha_ran*g_ran
    beta = H("IBC/v1/VVer", pp, c, v_pub, ctx, t)
    z_iden = alpha_iden + beta*id
    z_ran  = alpha_ran + beta*r
    return (t, z_iden, z_ran)

Pi.VVer.Verify(pp, c, v_pub, ctx, pi):
    beta = H("IBC/v1/VVer", pp, c, v_pub, ctx, t)
    accept iff
        z_iden*g_iden + z_ran*g_ran
        = t + beta*(c - v_pub*g_val)
```

The public value is part of the challenge transcript. A proof created for one
value therefore cannot be verified as a proof for another value. The proof size
is 96 bytes.

#### Security statement

`Pi.VVer` is complete, special sound for `R_VVer`, and zero knowledge. Under the
Discrete-Log Relation assumption, an accepted proof cannot accompany a valid
opening with `v != v_pub`, except with negligible probability.

### 6.3 Why Fiat Shamir is mandatory

The interactive forms are useful for deriving and testing the algebra, but the
deployed method uses Fiat-Shamir. An audit proof may be generated and verified at
different times, so it must be a static, independently verifiable object.

Hashing only the first message is insufficient. The complete public statement
must enter the transcript before the challenge is derived. Otherwise an attacker
could select responses and a first message, derive a challenge, and construct a
matching statement afterward. The context is also required so that a valid proof
cannot be replayed for another transaction or audit.

## 7 Advanced Method

### 7.1 Hidden Value Equality Proof

`Pi.VEq` is the mirror image of `Pi.IDEq`. For commitments `c0` and `c1` with the
same value, the value term cancels in `c0 - c1`, leaving

```text
c0 - c1 = (id0-id1)*g_iden + (r0-r1)*g_ran.
```

The shared Sigma engine is invoked with:

```text
U       = c0 - c1
bases   = [g_iden, g_ran]
witness = [id0-id1, r0-r1]
domain  = "IBC/v1/VEq"
```

The proof is one point and two scalars, or 96 bytes. It proves equality of two
hidden values without requiring the identities to be equal. Under the
Discrete-Log Relation assumption, an accepted proof for valid openings with
`v0 != v1` would reveal a non-trivial relation among the generators.

`Pi.VEq` proves equality but not validity of the values. In particular, it does
not show that either hidden scalar represents an amount in an acceptable range.

### 7.2 Full Equality and Re Randomisation Proof

If two commitments hold the same identity and value, their difference contains
only the difference between blindings:

```text
c0 - c1 = (r0-r1)*g_ran.
```

`Pi.FullEq` is therefore a one-base Schnorr proof with:

```text
U       = c0 - c1
bases   = [g_ran]
witness = [r0-r1]
domain  = "IBC/v1/FullEq"
```

It proves that one commitment is a re-randomisation of the other without
revealing the re-randomisation factor. Its proof contains one point and one
scalar, totaling 64 bytes.

### 7.3 Transaction Verification Proof

For one transaction, the verifier commonly needs both of the following:

1. the transaction commitment `c_tx` contains the same identity as an
   authenticated reference commitment `c_ref`; and
2. `c_tx` contains the declared public value `v_pub`.

`Pi.TxVer` composes the two representation proofs under one shared challenge.
The first clause uses

```text
U1 = c_ref - c_tx
bases1 = [g_val, g_ran]
witness1 = [v_ref-v_tx, r_ref-r_tx],
```

while the second clause uses

```text
U2 = c_tx - v_pub*g_val
bases2 = [g_iden, g_ran]
witness2 = [id_tx, r_tx].
```

#### Protocol

```text
Pi.TxVer.Prove(pp, c_ref, c_tx, v_pub, openings, ctx):
    alpha_val, alpha_1, alpha_iden, alpha_2 <- Z_p

    t1 = alpha_val*g_val + alpha_1*g_ran
    t2 = alpha_iden*g_iden + alpha_2*g_ran

    beta = H(
        "IBC/v1/TxVer", pp,
        c_ref, c_tx, v_pub, ctx, t1, t2
    )

    z_val  = alpha_val  + beta*(v_ref-v_tx)
    z_1    = alpha_1    + beta*(r_ref-r_tx)
    z_iden = alpha_iden + beta*id_tx
    z_2    = alpha_2    + beta*r_tx

    return (t1, t2, z_val, z_1, z_iden, z_2)

Pi.TxVer.Verify(pp, c_ref, c_tx, v_pub, ctx, pi):
    recompute beta from the full statement and both first messages

    check1:
        z_val*g_val + z_1*g_ran
        = t1 + beta*(c_ref-c_tx)

    check2:
        z_iden*g_iden + z_2*g_ran
        = t2 + beta*(c_tx-v_pub*g_val)

    accept iff check1 and check2
```

The two `g_ran` masks are independent because the two clauses use different
blinding witnesses. The proof contains two points and four scalars, totaling 192
bytes.

This proof is not smaller than separate `Pi.IDEq` and `Pi.VVer` proofs. Its
advantages are atomicity, one transcript challenge, and one combined MSM-based
verification path. The reference commitment must be authenticated before the
proof is checked. Without that trust anchor, the prover could create its own
reference commitment and the identity-match claim would not bind the transaction
to a registered user.

### 7.4 Multi Commitment Identity Equality Proof

For `n >= 2` commitments, pairwise Basic proofs require `n-1` separate
`Pi.IDEq` proofs. `Pi.MIDEq` folds all differences into one target using weights
derived after the complete commitment set is fixed.

For every `i` from 2 to `n`, compute

```text
gamma_i = H(
    "IBC/v1/MIDEq-gamma", pp,
    c1, ..., cn, ctx, i
).
```

Then form

```text
D = sum_(i=2..n) gamma_i*(c1-ci).
```

If every commitment has the same identity, the identity coefficient in `D`
cancels, and

```text
D = delta_v*g_val + delta_r*g_ran,

delta_v = sum_(i=2..n) gamma_i*(v1-vi),
delta_r = sum_(i=2..n) gamma_i*(r1-ri).
```

The prover runs the two-base Sigma proof on `D`:

```text
Pi.MIDEq.Prove(pp, commitments, openings, ctx):
    derive every gamma_i from the complete ordered commitment set
    compute delta_v and delta_r
    alpha_val, alpha_ran <- Z_p
    t = alpha_val*g_val + alpha_ran*g_ran
    beta = H("IBC/v1/MIDEq", pp, commitments, ctx, t)
    z_val = alpha_val + beta*delta_v
    z_ran = alpha_ran + beta*delta_r
    return (t, z_val, z_ran)

Pi.MIDEq.Verify(pp, commitments, ctx, pi):
    derive every gamma_i from the complete ordered commitment set
    compute D = sum gamma_i*(c1-ci)
    beta = H("IBC/v1/MIDEq", pp, commitments, ctx, t)
    accept iff
        z_val*g_val + z_ran*g_ran
        = t + beta*D
```

Each weight must depend on all commitments. If a weight were known before its
corresponding commitment was fixed, a malicious prover could choose commitment
differences whose unequal identity terms cancel in the weighted sum.

The proof remains 96 bytes for every `n`. The random linear combination adds a
`1/p` failure event: a non-zero identity-difference polynomial may evaluate to
zero. In the random-oracle model, an adversary making `Q` attempts has false-
statement success probability bounded by `(Q+1)/p` plus a negligible term under
the Discrete-Log Relation assumption.

### 7.5 Batch Verification

Suppose the verifier receives `m` `Pi.IDEq` proofs. Each individual proof defines
a residual group element

```text
E_j = z_val_j*g_val + z_ran_j*g_ran
      - t_j - beta_j*(c0_j-c1_j).
```

An individual proof is valid exactly when `E_j = 0`. Batch verification derives a
non-zero weight `delta_j` for every proof and checks

```text
sum_j delta_j*E_j = 0.
```

The implementation hashes the complete batch to derive deterministic 128-bit
weights. This keeps verification reproducible for offline audits. The combined
equation is evaluated as one MSM over `2m+2` bases.

If every proof is valid, the batch always succeeds. If at least one proof is
invalid, random independent 128-bit weights bound accidental acceptance by
`2^-128`; for publicly hash-derived weights, an adversary making `Q` grinding
attempts obtains the corresponding `Q * 2^-128` random-oracle bound.

A failed batch does not identify the failing proof. The verifier must then check
proofs individually or recursively bisect the batch.

## 8 Security Claims and Corrections

### 8.1 Separate knowledge from the application claim

A Sigma proof establishes knowledge of a representation. The conclusion that the
hidden identities or values are equal follows only after combining that extracted
representation with valid commitment openings and applying the Discrete-Log
Relation assumption.

This distinction prevents an incorrect unconditional claim such as "a false
identity equality is rejected with probability `1 - 1/p`." If the generator
relations were maliciously known, a prover could construct a valid representation
over the remaining bases even when the hidden identities differ.

### 8.2 Fiat Shamir binds the complete statement

The domain separator, public parameters, every public input, the context, and all
first messages must be included in the transcript. This turns each proof into a
static object tied to one statement and one intended use.

### 8.3 Public generators remove the setup trapdoor

Hash-to-group derivation from fixed labels prevents a parameter-generating party
from intentionally embedding known relations among the generators. The labels
and output encodings are part of the reproducible public parameters.

### 8.4 Summary of guarantees

| Component | Main guarantee | Bound or assumption |
|---|---|---|
| Commitment | perfect hiding | uniform `r` |
| Commitment | computational binding | Discrete-Log Relation assumption |
| `Pi.IDEq` | proof of representation knowledge; identity equality for valid openings | knowledge error `1/p`; DLR for equality conclusion |
| `Pi.VVer` | proof of representation knowledge; equality to public value | knowledge error `1/p`; DLR for value conclusion |
| `Pi.VEq` | hidden-value equality | knowledge error `1/p`; DLR |
| `Pi.FullEq` | same identity and value, represented as re-randomisation | knowledge error `1/p`; DLR |
| `Pi.TxVer` | conjunction of identity match and public-value match | knowledge error `1/p`; DLR; authenticated reference |
| `Pi.MIDEq` | common identity across `n` commitments | `(Q+1)/p` plus negligible term under DLR |
| `BatchVer` | sound aggregation of `m` verification equations | approximately `Q * 2^-128` for hash-derived weights |

## 9 Implementation Structure

The Rust crate separates generic proof mechanics from protocol-specific target
construction:

| Module | Responsibility |
|---|---|
| `params.rs` | deterministic generator derivation, identity hashing, value conversion |
| `commitment.rs` | commitment creation, opening verification, serialization, re-randomisation |
| `transcript.rs` | canonical Merlin transcript construction |
| `sigma.rs` | generic representation prover and MSM verifier |
| `ideq.rs` | interactive and non-interactive `Pi.IDEq` |
| `vver.rs` | interactive and non-interactive `Pi.VVer` |
| `veq.rs` | `Pi.VEq` wrapper over the shared engine |
| `fulleq.rs` | one-base `Pi.FullEq` wrapper |
| `txver.rs` | two-clause `Pi.TxVer` with one shared challenge |
| `mideq.rs` | commitment-set weighting and `Pi.MIDEq` |
| `batchver.rs` | deterministic batch weights and combined MSM verification |

The Basic interactive functions remain useful for algebraic unit tests. The
non-interactive wrappers derive their challenges internally so callers cannot
accidentally omit statement fields from the transcript.

Tests cover honest proofs, false statements, changed contexts, changed public
values, tampered responses, reordered commitment sets, proof-size invariants,
and batch rejection when one proof is invalid.

## 10 Cost and Evaluation

### 10.1 Structural cost

| Task | Basic approach | Advanced approach |
|---|---|---|
| Same identity across `n` commitments | `n-1` `Pi.IDEq` proofs; `96(n-1)` bytes | one `Pi.MIDEq`; 96 bytes |
| Identity and public value for one transaction | separate `Pi.IDEq` and `Pi.VVer`; 192 bytes | one atomic `Pi.TxVer`; 192 bytes |
| Equality of two hidden values | unavailable | one `Pi.VEq`; 96 bytes |
| Proof of re-randomisation | unavailable | one `Pi.FullEq`; 64 bytes |
| Audit of `m` proofs | `m` independent checks | one MSM over `2m+2` bases |

### 10.2 Measured prototype results

The recorded benchmark run reports:

- one-core throughput of approximately 8,275 transactions per second when each
  transaction is checked with Basic `Pi.IDEq` and `Pi.VVer`;
- `Pi.MIDEq` proof size of 96 bytes at `n = 2`, `10`, and `100`;
- at `n = 1,000`, `Pi.MIDEq` proving time of 9.47 ms versus 86.3 ms for
  `n-1` Basic proofs, a 9.1x reduction;
- at `n = 1,000`, `Pi.MIDEq` verification time of 13.1 ms versus 67.5 ms for
  separate proofs, a 5.2x reduction;
- BatchVer becoming faster than individual checks from approximately `m = 10`;
- at `m = 10,000`, BatchVer using about 47 microseconds per proof versus
  66-69 microseconds for individual verification, a 1.46x improvement; and
- no false acceptance or rejection in the recorded 10,000-run scenarios for
  honest proofs, false statements, replayed contexts, tampered responses, and a
  batch containing one invalid proof.

Small aggregate sizes have overhead. At `n = 2`, `Pi.MIDEq` replaces only one
`Pi.IDEq` and is slower; at a batch size of one, BatchVer is also slower than an
individual check. The Advanced methods provide their performance benefit when
there is meaningful aggregation.

## 11 Limitations and Trust Boundaries

### 11.1 No amount range proof

All values are scalars modulo `p`. `Pi.VEq` can prove that two hidden values are
equal even if both represent an invalid amount such as `p-1`. A deployment must
either establish amount well-formedness at issuance or add a range-proof system.

### 11.2 Reference commitments require authentication

`Pi.TxVer` establishes equality with the supplied `c_ref`; it does not establish
who issued that reference. The verifier must validate a signature or authenticated
registry entry before accepting the reference commitment as a registration
anchor.

### 11.3 Equality proofs reveal linkage

`Pi.IDEq` and `Pi.MIDEq` hide the identity but reveal that commitments are linked
to the same identity. The proofs should therefore be disclosed only to an
authorized verifier. Adding the verifier identifier to `ctx` prevents accidental
replay but does not make the proof cryptographically non-transferable. A genuine
designated-verifier construction remains future work.

### 11.4 Batch failure needs follow-up

Batch verification reports only whether the combined equation is valid. It does
not identify invalid members, so a failure requires individual verification or
recursive batch splitting.

### 11.5 Prototype status

The implementation measures cryptographic behavior and costs. Production use
would also require key and identity lifecycle management, authenticated storage,
protocol versioning, side-channel review, independent security review, and a
complete application-level threat model.

## 12 Conclusion

IBC commits an identity and value in one perfectly hiding group element, then
derives a family of selective-disclosure proofs from one representation-proof
engine. The Basic method supplies identity equality and public value verification.
The Advanced method adds hidden-value equality, re-randomisation, atomic
transaction verification, constant-size multi-commitment identity equality, and
batch verification without changing the commitment format.

The central design decisions are consistent across the method: publicly derived
generators prevent setup trapdoors; the complete statement and context are bound
through Fiat-Shamir; security statements separate knowledge extraction from the
application-level equality conclusion; and the implementation performs each
verification as a multi-scalar multiplication. The measured prototype confirms
the expected constant proof sizes and shows that aggregation becomes beneficial
once the proof set is large enough to amortize its setup cost.
