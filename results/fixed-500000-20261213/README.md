# Fixed-count run: 500,000

Correctness: 26 scenarios x 500,000 trials = 13,000,000 trials, zero errors.
Runtime: 17 operations x 500,000 measured executions = 8,500,000 executions.

Individual durations are retained in runtime/ and correctness/. All checkpoint summaries are in checkpoints.csv.
scenario-map.json labels correctness files. Logs contain progress and final verdict counts.

Runtime fixtures match benches/protocols.rs (MIDEq n=10); BatchVer verifies m=8.
Correctness uses fresh statements (MIDEq n=5), and BatchVer refreshes one of eight proofs per trial.
Runtime measurements exclude fixture setup and CSV writes. Proof creation includes its randomness; verification reuses a valid proof.
Correctness durations cover the entire scenario trial (fixture creation, proving, and checking), not isolated verification.
Each execution is timed with Instant; clock overhead is included. There are no unrecorded warmup loops.
Statistics describe individual execution durations; standard deviation is the sample standard deviation.
Checkpoint statistics are cumulative from iteration 1. total_operation_ns sums measured durations and excludes logging overhead.
Suites and operations run sequentially. These are fixed-count measurements, separate from Criterion estimates.

| Operation | Executions | Mean (us) | Std dev (us) |
|---|---:|---:|---:|
| batchver_m8_verify | 500,000 | 424.839 | 27.014 |
| protocols_basic_tx_prove | 500,000 | 154.466 | 11.504 |
| protocols_basic_tx_verify | 500,000 | 114.030 | 8.517 |
| protocols_commit | 500,000 | 79.795 | 7.084 |
| protocols_fulleq_prove | 500,000 | 52.129 | 4.679 |
| protocols_fulleq_verify | 500,000 | 52.337 | 5.213 |
| protocols_ideq_prove | 500,000 | 79.120 | 6.381 |
| protocols_ideq_verify | 500,000 | 57.084 | 6.142 |
| protocols_mideq_n10_prove | 500,000 | 171.878 | 11.980 |
| protocols_mideq_n10_verify | 500,000 | 191.376 | 13.638 |
| protocols_txver_prove | 500,000 | 136.548 | 10.256 |
| protocols_txver_verify | 500,000 | 112.354 | 8.149 |
| protocols_veq_prove | 500,000 | 78.320 | 6.212 |
| protocols_veq_verify | 500,000 | 57.541 | 5.653 |
| protocols_vver_prove | 500,000 | 75.033 | 6.560 |
| protocols_vver_verify | 500,000 | 57.712 | 5.605 |
| tps_transaction | 500,000 | 331.989 | 19.969 |
