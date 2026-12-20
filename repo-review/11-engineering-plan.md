# Engineering backlog in recommended order

These are proposed changes and acceptance tests. Keep compliance work separate from the IBC thesis. Before changing benchmarked code, freeze the version used for the thesis.

## 1. Define the contract

| Area | Change | Acceptance check |
|---|---|---|
| (IBC) API documentation | Give each proof one example and list public inputs, private inputs, output and remaining caller duties. Explain authenticated references, units, context lifetime and empty batch behavior. | A reader can choose between VEq and FullEq for equal amounts held by different people and explain why. |
| (COMPLIANCE) Source coverage | Name the authoritative ledger, define which events qualify, reconcile event IDs and totals before approval, and define how to handle missing data. | A missing feed produces an explicit incomplete-data outcome. A duplicate delivery counts once and two distinct purchases of equal value count twice. |
| (COMPLIANCE) Policy | Document currency conversion, rounding, refunds, timezone, accepted request dates and the inclusive 365-day window. | Compare against a simple plaintext calculator for day 635 versus 636 on day 1,000, exact limit, one cent above, late and future records. |
| (COMPLIANCE) Privacy claims | Replace broad README assurances with a per-party field inventory covering current value, signer, list lengths, expiry count and wallet lookup. Mark provider names as examples. | Walk through first and returning payments and match every visible package field to the inventory. |

## 2. Prevent accidental state loss

- [ ] **(COMPLIANCE) paypay.rs.** Reject duplicate registration without replacing account state. Return typed errors for unknown users. Test re-enrollment with both approved and waiting records and verify both lists are unchanged.
- [ ] **(COMPLIANCE) paypay.rs.** As a small prototype fix, serialize overlapping updates per user and define cancellation. For concurrent ingestion, track the exact event IDs in each pending proposal and acknowledge those IDs on acceptance. Test that a domestic event arriving during approval remains queued.
- [ ] **(COMPLIANCE) verifier.rs and operator.rs.** Design durable storage for decisions, used entries and recoverable replies. Give retries a stable round identifier. Persist the wallet's pending state as well. Test real process recreation before and after decision storage and before wallet acceptance. Require one decision, one application of the purchase and a retrievable response.
- [ ] **(COMPLIANCE) Operations.** Separate arithmetic errors from policy refusals internally. Define retry, expiry, key rotation and retention rules. Test old approvals after a registry update and track storage growth across many rounds.

## 3. Improve library and experiment usability

- [ ] **(IBC) commitment.rs and mideq.rs.** Redact secret fields from debug output. Add checked input construction for mismatched lengths and fewer than two entries. Test that invalid caller input produces a documented error and logs omit opening values.
- [ ] **(IBC) ctx.rs and batchver.rs.** Supply a realistic lifecycle example using structured contexts, explicit required counts and per-item handling after a failed group. Test empty work, repeated delivery and an already completed order.
- [ ] **(IBC) scripts/thesis_subset.py.** Use scenario-map.json with explicit expected outcomes instead of filename position. Replace assertions used for data validation with explicit errors. A reordered input set should reproduce the same table, while a missing scenario should fail clearly.
- [ ] **(IBC) Tests.** Run a small explicit RATES_N smoke test in routine automation. Keep long research runs separately labeled. Record compiler, flags, fixture policy and measured boundaries with each artifact.
- [ ] **(COMPLIANCE) Performance.** Record enabled features. Measure encoded package sizes, storage time and total decision latency while varying old, domestic and expired records independently. Define a memory budget and response deadline before choosing limits.

## Regression commands from the repository root

~~~powershell
cargo test --release --locked --lib --tests
cargo test --release --locked --manifest-path compliance/Cargo.toml --lib --tests
~~~

The existing suites provide a baseline. Add the acceptance cases above as each change is implemented. Passing the existing tests alone does not verify the new behavior.
