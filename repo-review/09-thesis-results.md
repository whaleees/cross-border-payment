# Thesis critique, chapters 4 and 5

## What I could verify

I checked the 17 saved 100,000-call timing means against their longer runs, the 26 decision checkpoints, selected heap and scaling rows, and the current release tests. See [timing-comparison.csv](timing-comparison.csv). Seven decision rows each show 100,000 acceptances and nineteen show zero, consistent with the reported totals of 700,000 and 1,900,000 given the stated labels. The headline timing values below agree with the saved means after rounding. This checks arithmetic and provenance at the summary level. It does not regenerate the original observations.

**(IBC) Medium — Give the reader one sensitivity result.** The largest absolute relative shift across 17 means from the first 100,000 to all 500,000 calls was approximately 1.34% for TxVer proving. The separate-proof verifier averaged 114.025 then 114.030 microseconds. TxVer verification averaged 112.379 then 112.354. The ordering survives extending this run. Both endpoints contain the same initial observations, so replication on separate sessions is still needed.

**(IBC) Medium — The curves answer different questions.** Lines 1430–1438 already explain the distinction. Reinforce it in figure titles. One curve tracks the average as repetitions accumulate. Another changes the amount of work per call. Flattening of a cumulative mean does not demonstrate scalability. A standard deviation of call times is also different from uncertainty about the mean across sessions.

## Read each result as a decision

### 4.1 IBC, from line 1457

**(IBC) Medium — Make the excluded work visible.** 80.8 microseconds is the cost with an opening ready. Show acquisition of identity bytes, conversion, sampling, commitment and encoding as a row of steps with only the timed portion highlighted. Likewise, 0 B of additional heap leaves stack, input and process memory unmeasured. Put “additional heap” wherever the zero appears.

### 4.2 MIDEq, from line 1516

**(IBC) High — Avoid a universal threshold.** In [the scaling data](../results/mideq_vs_ideq.csv), verification at n=2 costs 86.0 versus 66.2 microseconds. At n=5 it costs 132.8 versus 257.3. Five is the first sampled win. Sizes three and four remain unmeasured here. Chapter 5 already qualifies the measured points. Keep that precision in slides and oral answers.

**(IBC) Medium — Explain the two n=10 numbers next to each other.** Scaling verification gives 205.2 microseconds and the fixed run gives 190.7. The former is about 7.6% higher relative to the latter. They differ in session and procedure. Neither difference alone identifies the cause. Compare methods within the scaling row and use the fixed run for its stated descriptive purpose.

### 4.3 VEq, from line 1627

**(IBC) Medium — Add a reader-facing reason for the relation.** The fixed run gives 78.1 microseconds to prove and 57.9 to verify. A useful interpretation is matching a hidden amount across two records that may have different owners. Explain that disclosing a public value would change the task. Avoid ranking VEq against VVer solely by time.

### 4.4 FullEq, from line 1676

**(IBC) Medium — Explain the apparent paradox.** FullEq checks two fields yet takes 51.8 and 52.0 microseconds in the fixed run. When both fields must match, subtracting commitments leaves only the change in randomness to account for. This helps readers understand why a stricter statement can have fewer proof fields. Do not imply FullEq can replace VEq when different owners are allowed.

### 4.5 TxVer, from line 1725

**(IBC) High — Lead with the trade-off already documented near line 1786.** Relative to the separate proofs, generation saves approximately 11.4% and verification saves about 1.4% using the unrounded checkpoints. The verifier's extra heap rises from 6,208 to 12,032 bytes, about 94% more. Proof bytes stay at 192. A verification-heavy deployment has a weaker reason to switch than a prover-heavy one.

**(IBC) Minor — Explain rounding.** The 8,898 verification operations per second are consistent with the unrounded mean. Dividing a million by the printed 112.4 gives about 8,897. State that derived rates use unrounded durations. Prefer “local commit, prove and verify” over the unqualified term “end-to-end” even though the paragraph carefully defines it.

### 4.6 BatchVer, from line 1788

**(IBC) High — Give total delay alongside per-proof cost.** At m=8 the fixed mean is 426.55 microseconds for a decision covering eight proofs, or 53.32 per proof. At m=10,000 [the scaling data](../results/batchver_vs_individual.csv) show 465.54 milliseconds total and 46.55 microseconds amortized. A user still waits for the group decision and potentially for the group to fill. Add a latency budget.

**(IBC) Medium — State how much memory buys the speedup.** At m=10,000 sequential verification takes about 680.41 milliseconds. Grouping saves roughly 215 milliseconds at a peak additional heap of about 12.8 MiB versus 5,952 bytes sequentially. Report a smaller operating point as well. At m=1 the group method loses and m=10 is the first measured win in that sweep. Sample 2–9 before recommending a minimum batch.

## Chapter 5, from line 1876

**(IBC) High — Keep the three answers but make the practical result easier to find.** The third answer packs fixed means, scale results and heap figures into one paragraph. Lead with the conditional recommendation. Preserve representative numbers and refer to the six sections for the rest. In the second answer put the qualification about specification and implementation in the opening sentence.

**(IBC) Medium — Make future work falsifiable.** Specify independent sessions, randomized method order, a fixed machine profile and a practical difference worth detecting before collecting more data. Report per-session paired differences, percentiles and peak heap. A larger count inside one session cannot answer whether a small gain persists across restarts.

### Suggested Indonesian wording for the performance takeaway

> Pada konfigurasi yang diuji, manfaat penggabungan bergantung pada ukuran masukan dan biaya memori. Π.MIDEq dan BatchVer lebih cepat daripada pembanding pada titik ukur mulai n = 5 dan m = 10. Titik peralihan yang tepat belum ditentukan. Pada Π.TxVer, penurunan waktu lebih besar pada pembentukan bukti daripada pada verifikasi. Waktu verifikasi rata-rata turun sekitar 1,4%, sedangkan puncak tambahan alokasi heap meningkat dari 6.208 B menjadi 12.032 B. Hasil ini menggambarkan biaya operasi lokal pada konfigurasi pengujian.

This is an editorial suggestion for the third answer. It leaves the existing three-question structure intact.
