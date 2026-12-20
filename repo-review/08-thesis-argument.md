# Thesis critique, chapters 1 to 3

Reviewed the active Indonesian undergraduate manuscript at [content.typ](../ta-kresna/src/undergraduate-thesis/content.typ). Line numbers refer to the working copy. The thesis deliberately studies Kresna's IBC work. A full payment deployment is outside that research question. Keep compliance findings in the separate system review.

## Chapter 1, lines 18–82

**(IBC) High — The motivating gap needs one concrete decision.** Lines 22–32 make a reasonable progression from data sharing to privacy to equality checks. The missing link is why a specific verifier needs evidence beyond an assertion. Add a short example with a reference receipt, two records, a public purchase amount, which party has the openings and the precise output required. End by naming what an ordinary signed assertion leaves the verifier reliant on.

**(IBC) High — Separate feasibility from adoption.** The cited privacy concerns motivate reducing disclosure. They do not by themselves establish how often a network would use each proof. Retain the manuscript's component-level limitation. Frame the decision as whether these relations can be implemented and at what measured cost. Avoid claiming the study establishes market demand or a required compliance procedure.

**(IBC) Medium — The contribution is distributed across several sentences.** Lines 74–80 correctly credit the underlying primitives. Add a table with one row per contribution, its closest inherited idea, the author's precise design choice, the implementation artifact and evidence. A newly named operation alone does not establish originality.

**(IBC) Medium — Align the questions and metrics.** RQ3 explicitly asks about time and memory. Proof bytes and throughput appear elsewhere. Identify bytes as a supplementary communication metric and reciprocal time as a derived estimate. Distinguish a target inherited from a proposal from a threshold validated by an actual application.

**(IBC) Minor — Clarify “identity” early.** A beginner may imagine a verified legal person. Define the encoded identifier and the assumed authenticated reference before introducing TxVer. Use “same encoded identity” in the example.

## Chapter 2, lines 84–608

**(IBC) Medium — Use the review to make choices.** For each closest work, identify the public inputs, who must know the secrets, result disclosed and applicable comparison. End the review with the remaining design question. General research on payment privacy provides motivation but is a weak baseline for a microsecond comparison.

**(IBC) Medium — Explain why the baselines are fair.** Matching every record against one anchor takes n minus one checks. All possible pairs would answer redundant questions. Give this intuition before the benchmark. For TxVer explain why the comparison uses the same reference, amount and transaction in both paths.

**(IBC) Minor — Reduce notation switching.** Put a small running example immediately before the formal definitions. Use the same owner and value through IDEq, VEq and FullEq. Define n as commitments and m as existing proofs each time the performance discussion moves between them. Gloss the Greek prefix Π as a protocol label.

## Chapter 3, lines 609–1424

**(IBC) High — Tie RQ2 to the exact object studied.** The thesis already records differences between the written model and the Rust implementation for TxVer and BatchVer. Move a short applicability statement beside each affected result. Label what the specification argues, what the program implements, what was tested and what remains unreviewed. This is a scope recommendation. I did not independently evaluate the cryptographic arguments.

**(IBC) High — Define the experimental unit accurately.** Around lines 1326–1334 the text describes fresh data per execution and specifically mentions slot eight. The archived rates.rs lines 233–236 keep seven members fixed. Make the exception explicit in the general data description and table captions too. The decision unit is a batch with one refreshed item. Variation across wholly new batches remains unmeasured by that experiment.

**(IBC) Medium — Differentiate test categories.** A wrong statement processed by the provided prover, a changed context and a modified response exercise different checks. Keep their outcomes separate even when all counts are zero. The phrase describing a cheating prover could be narrowed to “generated negative cases using the supplied proving code.” The chapter 4 limitation already points in this direction.

**(IBC) Medium — Compute the rule of three at the right level.** For zero observed errors in 100,000 independent trials from one stable scenario, the approximate one-sided 95% upper limit is 0.003%. It describes that generator under the sampling assumptions. It does not characterize arbitrary future inputs. With seven fixed items describe the estimate as conditional on that fixture. Do not treat 26 separate intervals as one simultaneous guarantee.

**(IBC) Medium — Explain why the first 100,000.** The extraction script fixes four checkpoints from a longer run. State whether this reporting rule was chosen before viewing results, if known. Otherwise call it a reporting subset and present a sensitivity check. See the numerical review.

**(IBC) Minor — Make reproducibility practical.** Preserve the manuscript's separation between narrative and provenance. In the evidence bundle include a map from each chapter 4 table to its source CSV, row selector, conversion, rounding rule and script version. Record build flags and fixture reuse. Keep local machine paths out of the book.
