# IBC and compliance reading guide

For next steps, open [10 — Thesis action plan](10-thesis-plan.md) and [11 — Engineering backlog](11-engineering-plan.md).

Start with the purchase example. If you are preparing for the thesis defense, read the two thesis notes next. All paths in the notes are relative to the repository root unless linked directly.

## Explanation

1. [What the system does, with a worked purchase](01-start-here.md)
2. [IBC for beginners, from a receipt to a proof](02-ibc.md)
3. [Compliance, one payment through five calls](03-compliance.md)
4. [How it is built, tested and measured](04-build-and-evidence.md)

## Critique

5. [Is the problem well chosen? Compare alternative methods](05-problem-and-method.md)
6. [IBC implementation and measurement](06-ibc-critique.md)
7. [Compliance policy, data, state and operations](07-compliance-critique.md)
8. [Thesis chapters 1–3, motivation and methodology](08-thesis-argument.md)
9. [Thesis chapters 4–5, numerical checks and suggested wording](09-thesis-results.md)

## What I would prioritize

1. **(COMPLIANCE)** Establish who guarantees that the incoming transaction history is complete. State where independent checking begins. Define recovery when approval succeeds but the wallet has yet to install the new state.
2. **(IBC)** Present the cost of each decision alongside the information it reveals. The strongest empirical case is for grouping sufficiently large workloads. The TxVer verification gain is small and consumes more heap.
3. **(IBC)** For the thesis, mark which conclusions concern the specification, which describe tests of Rust code and which describe one measurement session. Archive the evidence needed to reproduce the figures.

## Scope and evidence

[code.csv](code.csv) is an automated inventory of 152 files, including 50 Rust files, scripts, manifests and Typst material. It includes working-tree files and frozen source copies. It omits generated build, target and backup directories and only covers the listed file types. Its final column counts textual matches including test assertions and comments. It is not a defect count. [timing-comparison.csv](timing-comparison.csv) compares all 17 cumulative timing series.

I used automated source scanning, targeted reading of the main code paths and manuscript, release tests and saved result checks. I did not manually inspect every line of every file, independently validate the bibliography, rerun the long experiments, review the rendered thesis layout or audit cryptographic security. The critique is confined to problem definition, functional behavior, engineering, evaluation and academic presentation. High, medium and minor indicate review priorities, not exploit severity. Proposed tests are suggestions unless explicitly reported as run. The thesis and application sources were left unchanged.
