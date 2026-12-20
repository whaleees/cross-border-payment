# IBC from the ground up

## Making one receipt

In [commitment.rs](../src/commitment.rs), an Opening contains three secret numbers. The first represents an identity, the second a value, the third fresh randomness called blinding. The provider needs to keep these numbers for future proofs. The public commitment can be encoded in 32 bytes. There is no ordinary decrypt operation. To open it, present the three numbers so the recipient can recompute and compare.

The formula is `C = id × G_id + v × G_val + r × G_ran`. Read this as three contributions combined into one object. Each G is a shared mathematical point with a different job. Multiplication here means scaling a point by a number. Rust calls those numbers scalars. Ristretto supplies a set of points with consistent addition and encoding rules. [params.rs](../src/params.rs) produces shared points, converts integer amounts and maps identity bytes into numbers. A hash makes a deterministic fingerprint of bytes. It cannot decide whether two spellings describe the same human.

**Hiding** concerns what a reader can infer from the receipt by itself with properly sampled randomness. **Binding** concerns the difficulty of changing what one committed to later. These are distinct claims with assumptions. Two receipts for the same purchase usually look different. Rerandomization changes the appearance again. The owner must update the blinding in the opening too.

Addition works across receipts. Add the commitments and each of the three contributions adds up separately. The resulting identity contribution is a sum too. This explains why the compliance code checks ownership separately and uses a value-only comparison for the total.

## Making a proof

A statement is the public question. A witness is private information that lets someone justify the answer. A proof is the message sent to the checker. Zero knowledge describes the goal of revealing no extra witness information beyond what follows from the public statement and result. The statement can itself reveal something sensitive.

Think of a short exchange. The prover prepares a randomized first message. A challenge selects a question. The prover computes a response using the secret. The verifier checks that the messages fit together. In the noninteractive version both computers derive the challenge from a precisely ordered record of the public inputs and messages so far. This record is called the transcript. The verifier can work later without a live conversation.

[schnorr.rs](../src/schnorr.rs) illustrates the exchange. [sigma.rs](../src/sigma.rs) handles proofs involving several contributions. [transcript.rs](../src/transcript.rs) uses Merlin to build the record. [ctx.rs](../src/ctx.rs) labels where the proof belongs with a round identifier, stage, vector, slot and earlier-message fingerprint. Context is like printing the order number on a receipt. The application still has to remember which orders are open.

## Which question should I ask?

| Module in src | Question | What remains undecided |
|---|---|---|
| ideq | Do two commitments share an identity? | Amounts may differ. |
| vver | Does one amount match a public number? | Who owns it? |
| mideq | Do at least two commitments all share an identity? | Whether the set is complete. |
| veq | Do two private values match? | Owners may differ. Neither value has to be published. |
| fulleq | Do both identity and value match? | Randomness can differ. Two copies may describe the same event. |
| txver | Does this receipt match the reference owner and the stated public amount? | Who authenticated that reference? |
| batchver | Do all these already-made IDEq proofs pass together? | A failure alone does not locate the bad item. |

Try three receipts, Alice 20, Alice 30 and Bob 20. The first two pass IDEq. The first and third pass VEq. Neither pair passes FullEq. A fresh receipt for Alice 20 can pass FullEq against the first even if its bytes differ.

MIDEq replaces many comparisons against one anchor with one proof about the list. BatchVer starts later, when separate proofs already exist. It combines verification work. For ten receipts the anchor approach uses nine IDEq proofs. At the sizes in [sizes.txt](../results/sizes.txt) that is 864 bytes versus 96 for MIDEq, excluding inputs. Both sides still process the list. TxVer takes 192 bytes, equal to IDEq plus VVer at 96 each. Combining work can save time without saving bytes.
