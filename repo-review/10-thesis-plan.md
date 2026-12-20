# What to do before submitting

Assumption: the immediate deliverable is the IBC undergraduate thesis. These are suggested priorities. Check off a change only after reviewing the manuscript or saving the evidence. The section references point to ta-kresna/src/undergraduate-thesis/content.typ.

## First pass with existing evidence

- [ ] **(IBC) Chapter 1, motivation.** Give one verifier a choice between trusting a signed assertion and checking a relationship itself. State who issued the reference and what remains private. Keep the spending rule hypothetical. A reader should be able to explain why an independent check matters and when a signature would suffice.
- [ ] **(IBC) Chapters 1–2, contribution.** For each of the six research objects, list the closest cited method, inherited idea, your design or implementation choice, and evidence. Cite the original work for inherited techniques. Describe a contribution as integration or evaluation where novelty has not been established.
- [ ] **(IBC) Chapters 3–5, RQ2.** For TxVer and BatchVer, place the existing specification deviations beside the relevant results. Distinguish the argument for the stated model, the Rust behavior tested, and the remaining review needed. Keep the same qualifications in the abstract, conclusion and slides. Ask an independent reviewer to assess any stronger claim before including it.
- [ ] **(IBC) Chapter 3, data generation.** State the BatchVer exception in the general description of fresh inputs as well as the detailed procedure. The archived rates.rs keeps seven entries fixed and refreshes slot eight. Treat the zero-error estimate as conditional on the generator and fixture. Keep counts per scenario.
- [ ] **(IBC) Chapter 4, reporting.** Keep all six existing sections. Label every plotted size axis as repetitions, commitments or proofs. Distinguish proof bytes from total message bytes, additional heap from process memory, and local operations per second from payment throughput. State that rates use unrounded means.
- [ ] **(IBC) Chapter 5, decision.** Retain the three numbered answers. In the third, lead with which workloads benefited and what they cost. Put the precise timing tables in chapter 4. Use the wording in [09](09-thesis-results.md) as a starting point.

### Suggested Indonesian text to adapt

**(IBC) Motivation**

> Misalkan pemeriksa memiliki komitmen acuan yang telah diautentikasi dan mengetahui nominal transaksi. Pemeriksa ingin memastikan bahwa transaksi tersebut terkait dengan identitas pada acuan dan memuat nominal yang dinyatakan. Jika pemeriksa menerima penilaian penyedia data, pernyataan bertanda tangan dapat mencukupi. Penelitian ini mengkaji kebutuhan yang berbeda, yaitu ketika pemeriksa perlu memeriksa sendiri kedua relasi tersebut tanpa memperoleh identitas pengguna. Keabsahan identitas pada saat penerbitan acuan tetap menjadi asumsi.

**(IBC) BatchVer sampling**

> Pada pengujian keputusan BatchVer dengan delapan bukti, tujuh bukti pertama dipertahankan selama pengujian. Pada setiap pengulangan, bukti kedelapan beserta masukannya dibangkitkan kembali sesuai dengan skenario. Dengan demikian, hasil pengujian menggambarkan variasi pada satu posisi dengan tujuh bukti pendamping yang tetap.

**(IBC) TxVer interpretation**

> Dibandingkan dengan dua bukti terpisah, rata-rata waktu pembentukan bukti Π.TxVer turun sekitar 11,4% dan waktu verifikasi turun sekitar 1,4% pada sesi pengukuran ini. Puncak tambahan alokasi heap saat verifikasi meningkat dari 6.208 B menjadi 12.032 B. Kedua pendekatan menghasilkan total ukuran bukti 192 B. Manfaat waktu yang lebih besar teramati pada sisi pembentuk bukti.

## Verify the evidence before collecting more

- [ ] **(IBC) Preserve the original run.** Archive the source snapshots, Cargo files, toolchain information, scenario map, metadata, measurement scripts, result files and figure scripts together. Include the untracked files that actually produced the figures. Review them for private paths and data before sharing. Regenerate one timing table and one correctness table from a clean copy.
- [ ] **(IBC) Use the [existing comparison](timing-comparison.csv).** Explain why the first 100,000 observations were reported. If the rationale was never recorded, say so. Report the largest absolute mean shift of about 1.34% when extending to 500,000. Both summaries share observations. They cannot establish repeatability across sessions.

## Only run new experiments if the claim needs them

| Claim you want to make | Evidence to collect | If time runs out |
|---|---|---|
| (IBC) Verification savings are repeatable | Run both methods in several independent sessions on matched fixtures, vary order, and save paired differences per session. Predefine a useful time saving. Report variability across sessions. | State the observed 1.4% difference for this session only. |
| (IBC) A particular size is the switching point | Add n=3,4 and m=2 through 9 under the same scaling procedure, repeating neighboring comparison points too. | Say first measured win at n=5 and m=10 in that sweep. |
| (IBC) Batch results generalize across compositions | Generate all eight inputs afresh per trial and vary the changed position. Report this separately from the fixed-seven experiment. | Limit the result to the original fixture. |
| (IBC) Grouping helps a service meet deadlines | Measure queue delay, total group time, memory per worker and fallback cost under a declared workload. | Report local computation only. |

If only one new experiment fits, prioritize independent TxVer sessions. The small verification difference is the easiest performance result to overinterpret. Preserve the original measurements and label the new study separately.
