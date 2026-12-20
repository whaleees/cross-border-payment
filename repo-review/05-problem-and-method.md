# Is the problem real, and does the method fit?

The repository demonstrates a genuine information conflict. A party might want assurance about spending without receiving a person's complete history. The evidence here establishes a technical use case. It cannot establish how many providers face this exact decision or what a particular jurisdiction requires. The following judgments concern the scenario in the project.

## Challenge the premise first

- **(COMPLIANCE) High — Who needs independent verification?** The root README assumes a network distrusts the wallet's calculation but accepts the wallet as the source of customer data. This is coherent if the goal is accountability for processing an already accepted history. If the main problem is missing or misclassified source events, it addresses only part of it. Identify one concrete dispute and show what evidence each party could inspect before and after this system.
- **(COMPLIANCE) High — Policy needs an owner.** The README introduces a yearly limit through an anti-money-laundering example. The code implements one amount test on a fixed period. A real requirements document should name the decision maker, covered purchases, exclusions, unit, effective date, review path and reason for sharing each field. Treat the limit as hypothetical until those requirements are established.
- **(COMPLIANCE) High — Two-way privacy needs a precise definition.** The root README's retrieval language suggests a private query. PayPay looks up the temporary ID and sees the amount and verifier. The verifier sees history dimensions. Describe the actual privacy goal separately for each participant. Show one sample request and package with private fields crossed out.
- **(IBC) Medium — Why these relations?** The thesis motivates minimal disclosure well, then moves quickly from that principle to a family of proofs. Give a decision for each. A sale needs an amount match. Reconciling two confidential records might need hidden equality. A case requiring only one public amount provides little justification for the full family.
- **(IBC) Medium — What is special about crossing borders?** Equality operations do not depend on nationality. The international example motivates independent institutions and different disclosure needs. Make this distinction explicit so the results can also be applied to other settings without implying cross-border interoperability was measured.
- **(IBC) Medium — Define privacy success alongside speed.** A faster proof can still disclose an unwanted relationship. Count which fields, counts, equality facts and identifiers each role learns. Compare these with the minimum required decision.

## Compare credible alternatives

| Question to settle | Simpler candidate | What would justify the added work? |
|---|---|---|
| (COMPLIANCE) Can the network rely on the provider's calculation? | A signed yes/no statement with a case ID and later audit | Immediate independent checking of a transition matters enough to pay for proofs and shared state. A signature alone identifies the speaker. |
| (COMPLIANCE) Can a trusted party see the history? | Central ledger with restricted access | Avoiding plaintext concentration outweighs operating a shared used-entry service and handling proofs. |
| (COMPLIANCE) Can the policy use a fixed calendar period? | A signed running total per period | Exact rolling expiry is important. A calendar reset changes which purchases count. |
| (IBC) Are there only two records? | IDEq | MIDEq has a measured overhead at two. Choose it for workloads where one list proof earns its cost. |
| (IBC) Are proofs arriving one at a time? | Verify immediately | Batching saves enough computation to cover waiting, additional memory and failed-group handling. |

**(COMPLIANCE) Decision experiment.** Replay the same synthetic month through a plaintext reference calculator, a signed-answer mock and the prototype. Include an exact-limit sale, expiry, a refund, a retry and a period with no foreign payments. Record agreement, fields exposed, storage, bytes and response times. Mark unsupported cases explicitly. This separates the value of the privacy mechanism from the cost of implementing the policy.

**(IBC) Decision experiment.** Benchmark the distribution of list sizes expected by the application. Report both weighted average cost and the slowest common cases. A large speedup for long lists may contribute little if most users have one prior record.
