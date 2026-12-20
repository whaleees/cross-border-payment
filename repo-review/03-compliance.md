# Follow a payment through the code

Open [story.rs](../compliance/tests/story.rs) first. Its world() function creates the participants. Its pay() function contains the whole conversation in five calls. A Rust struct is a named collection of data. Calling a method on one here plays the part of sending a message to an organization. The test runs them in the same program.

## Before checkout

1. [operator.rs](../compliance/src/operator.rs) registers verifier identifiers, public keys and limits. A private signing key makes a signature. Its public counterpart lets others check who signed and which data they signed. The operator signs the registry. The wallet and verifier must already trust the operator's public key.
2. [paypay.rs](../compliance/src/paypay.rs) registers a local user. It combines a provider secret with identification data, called KYC or “know your customer” data, to derive an internal number. This is where real identity becomes a mathematical input.
3. A domestic purchase enters a waiting list. Each record holds two commitments. The first hides owner and amount. The second hides the day using the value field and zero identity. The wallet also stores the private data needed to use both. The date is kept separate so the system can reason about age without treating a date as money.

## The five calls

**issue_tid** makes a fresh commitment to the owner with zero amount. The wallet keeps a lookup entry and its opening information. The verifier gets the temporary handle. The wallet can tell whose handle it is.

**ask** creates and signs a request, then remembers it under a fresh round ID. See [request.rs](../compliance/src/request.rs). The amount is already public to these parties. The threshold depends on the verifier. [params.rs](../compliance/src/params.rs) uses Singapore cents and a 365-day period. On day 1,000, days 636 through 1,000 count. Day 635 has expired.

**respond** checks the signature and registry policy, accepts the wallet's current day or the preceding day, and consumes the handle. It removes expired waiting entries and totals the live old amounts, live domestic amounts and requested purchase with checked integer addition. An overflow or excessive sum produces OverLimit. Otherwise build_package prepares the evidence and stages a proposed update.

The first round has a registration tag and proof linking it to the handle. A later round has the previous signed list, token and opening for its one-use marker. [package.rs](../compliance/src/package.rs) separates the data from the proofs. Both sides fingerprint the data, then include that fingerprint in proof contexts. This tells each check which proposed update it belongs to.

**decide** calls check and finish in [verifier.rs](../compliance/src/verifier.rs). The verifier retrieves its own question. It checks the prior signature and unused marker or the first registration tag, then checks list lengths and required proof types. Here is how the pieces fit.

| Question | Evidence |
|---|---|
| Whose history is being used? | MIDEq links the handle with old and domestic receipts when any exist. |
| Is this the requested purchase? | TxVer checks owner and amount. FullEq compares the day commitment with a public reference for today. |
| Can the range checker read this kind of commitment? | VEq links each domestic amount to a copy with just value and randomness. |
| Did the records survive rearrangement? | The shuffle checks a common rearrangement for receipts and days with refreshed randomness. For a single record the verifier compares the lists directly. |
| May the tail be discarded? | A range proof checks that each discarded day is earlier than the cutoff. With no discarded records this proof is absent. |
| Is the retained total allowed? | VEq links the sum of the kept commitments to a value-only commitment. Range proofs check domestic amounts, the sum and the remaining allowance. A nonnegative allowance means the sum fits. |

A range proof shows a hidden number lies within specified bounds. The library used here is Bulletproofs. The shuffle is like mixing sealed envelopes while preserving which date goes with which purchase. The verifier learns the number discarded. The wallet knows the correspondence.

finish signs a token for the kept list. A nullifier is a marker for a consumed state. A first registration instead records the tag. Only a successful insert into the shared set releases the new token. A preliminary read alone would let two concurrent decisions both think an entry was unused.

**accept** checks the signer, next commitment and signature against the proposed list. It installs the approved list and token and removes the included domestic records from the queue. If the approval message goes missing, resend can return the completed token while the verifier still has it. That completes a state update. A merchant receiving money would require a separate payment system.

## Where the rest lives

Under compliance/src, hash.rs and ctx.rs organize fingerprints and proof labels. tag.rs deals with enrollment, state_token.rs with signed history, range.rs with bounds. In shuffle/, mod.rs organizes the grid and keys, argument.rs coordinates the proof, product.rs, hadamard.rs, svp.rs and zero.rs handle intermediate product and vector checks, and multiexp.rs handles combinations of many points. A grid is a way to organize a long list into rows and columns. It does not partition the customer's spending by country.
