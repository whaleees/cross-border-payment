# Scenario-to-source record

Authority: the four revised `docs/proposed-method*.docx` documents. Paragraphs
and tables were read by iterating `document.element.body` in document order;
protocol tables were included. Older drafts and integration documents are not
the authority for this demo. Section numbers below refer to those DOCX headings.
Observed results refer to [transcript.txt](transcript.txt), not predicted results.

| Cases | Specification | Implementation | Observed outcome |
|---|---|---|---|
| I1, I2 | [Overview](../../docs/proposed-method.docx) §§3, 3.1, Algorithm 0 | [params.rs](../../src/params.rs) `PublicParams::setup`; [commitment.rs](../../src/commitment.rs) `commit`, `verify` | Correct opening accepted; changed value rejected |
| M1, M2 | [Advanced](../../docs/proposed-method-advanced.docx) §2, Protocol 3 | [mideq.rs](../../src/mideq.rs) `gammas`, `MIDEqProof::{prove,verify}` | Shared identity accepted; one different identity rejected |
| M3 | Advanced §2, common input `n >= 2` | `MIDEqProof::prove` length assertion | Exact input-guard panic; no proof or verification |
| V1, V2 | Advanced §3, Protocol 4 | [veq.rs](../../src/veq.rs) `VEqProof::{prove,verify}` | Equal values across different identities accepted; unequal values rejected |
| F1, F2, F3 | Advanced §3.1 | [fulleq.rs](../../src/fulleq.rs) `FullEqProof::{prove,verify}` | Changed blinding accepted; changed identity/value each rejected |
| T1, T2 | Advanced §4, Protocol 5, Theorem 5 | [txver.rs](../../src/txver.rs) `TxVerProof::{prove,verify}` | Both claims accepted; identity mismatch rejected |
| T3, T4 | Advanced §4; Overview §5.2 [P2] | `txver.rs` `challenge`, `merge_weight`, `verify` | Changed declared value/context rejected |
| B1, B2 | Advanced §§5–5.2, Algorithm 6 | [batchver.rs](../../src/batchver.rs) `weights`, `batch_verify`; [ideq.rs](../../src/ideq.rs) `IdEqProof::prove` | Valid batch accepted; second proof's `z_val + 1` rejected |
| B3 | Advanced §5.2 practical note; [IDEq](../../docs/proposed-method-ideq.docx) §5 non-interactive protocol | `IdEqProof::verify` on each batch item | Actual acceptance flags `[true, false, true]`; diagnostic matched |

All cases passed in the captured run. False-statement equality scenarios use
actual commitments and their openings, not fabricated verifier responses. The
proving APIs do not pre-check equality; returning a proof object is not evidence
that it verifies. Supported public-field tampering is also used (T3/T4, B2/B3).

## Specification comparison and limitations

- **IBC API difference:** Algorithm 0 samples `r` inside Commit and returns the
  commitment/opening pair. `commit(pp, &Opening)` instead takes caller-supplied
  blinding; `random_blinding()` separately samples it. The additive commitment
  equation and setup checks match. This demo deliberately supplies fixed synthetic
  blindings, so it does not demonstrate production hiding with uniform secrets.
- **MIDEq/VEq/FullEq:** witness formulas and statement/context bindings match the
  revised specification. FullEq uses a separate `IBC/v1/FullEq` domain. MIDEq's
  shape assertions enforce the specified input domain; semantic equality is
  checked by verification, not by the prover's API.
- **MSM accounting difference:** Advanced §2.1 and overview §6 count MIDEq's
  verification as `n + 3` MSM bases including `t`. In
  [sigma.rs](../../src/sigma.rs) `verify_terms`, `t` is compared on the right,
  outside the MSM; MIDEq supplies `n` target terms plus two response bases
  (`n + 2` MSM inputs). The equation is equivalent. No measured cost is claimed.
- **TxVer verification deviation:** Protocol 5 steps 7–9 specify two equations
  and exact Boolean AND. §4.1 also promises one seven-base MSM. The code realizes
  that MSM by hashing the full statement **and proof responses** under an extra
  `IBC/v1/TxVer-delta` domain, then checking a weighted sum of the two residuals.
  This is not literally the specified AND, and introduces another hash beyond
  the stated “one hash.” Honest equations satisfy it; agreement on these examples
  does not establish equivalence for all malicious proofs. The additional
  hash-weighted aggregation needs a corresponding specification/security argument.
  The demo preserves and accurately reports the implemented verifier.
- **BatchVer weight deviation:** §5.1 permits deterministic hash-derived weights,
  which matches the implementation's binding of every statement, context and
  proof before deriving weights. Algorithm 6 uses nonzero weights in
  `{1,...,2^128}`. `weights` instead calls
  [transcript.rs](../../src/transcript.rs) `Challenge::challenge_scalar`, reducing
  64 hash bytes modulo the scalar order, including possible zero. Do not directly
  attribute the specified 128-bit distribution/theorem to this code. The revised
  hash-derived option also carries query-count factor Q, unlike a blanket
  per-batch `2^-128` claim. No numerical security bound is inferred from this run.
- BatchVer implements Π.IDEq batches only. Other generalizations mentioned in
  Advanced §5 are not exposed here. Empty-batch acceptance exists in code but is
  not used as the demo's valid case. B3 checks individual flags rather than
  claiming that a rejecting batch identifies an item by itself.
- Overview §7 and Advanced §§3–4: equality does not enforce sensible amount ranges
  or authenticate a real identity. Synthetic references are not signed. Shared
  identity proofs disclose linkage. Successful tests do not prove security.

No cryptographic implementation was changed to reconcile these differences.
