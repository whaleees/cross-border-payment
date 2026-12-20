# What is this project trying to do?

Imagine paying abroad with your usual wallet. The network accepting the payment asks your wallet provider, “Including this purchase, is the customer still within our spending limit?” Your provider knows your history. The network would like a reason to believe the answer. Sending every receipt would give it considerably more information than the question requires.

The repository explores how the wallet could send **evidence that a calculation followed certain rules** while keeping much of the underlying data private. The network can check that evidence on its own computer. In this project the limit is an example policy. The country and company names are roles in a simulation. No bank connection, legal determination, currency exchange, transfer of funds or final settlement happens here.

## Two things are being built

**IBC** means Identity-Binding Commitment. Imagine a sealed receipt with an owner and an amount. IBC makes those receipts and lets the holder answer precise questions about them. One question is “Do all these receipts have the same owner?” Another is “Does this receipt match the amount on the checkout screen?” The undergraduate thesis studies these building blocks and their costs.

**COMPLIANCE** decides which questions to ask, what counts as prior history, how to handle dates and what to remember after approval. It combines IBC with other tools. One successful proof of matching owners cannot answer whether the total is below a limit.

## Follow one example by hand

Suppose the limit is 500 units. The prior approved list has a 100-unit payment inside the window and a 250-unit payment outside it. The wallet has also recorded a recent domestic purchase of 30. You now request 320.

1. The wallet starts with the two old records, includes the domestic one and creates the new one. Four records are involved.
2. It puts the expired payment aside. The three counted amounts sum to 450. The remaining allowance is 50. We know those figures because we are playing the wallet in this example.
3. The network sees the requested 320 and its own limit. It checks evidence about the old list, the person, the new amount and date, the rearranged list, the expired part and the allowed total. It can count the records. It does not receive a plaintext list of the three amounts.
4. The network records that this old state has been used and signs the next state. The wallet checks that signature and keeps the three remaining records. A future round starts there.

Change 320 to 370 and the sum is exactly 500, which fits. Change it to 371 and the wallet stops before making the package. This distinction matters. A refusal from the wallet is different from independently checking a proof that the customer exceeded the limit.

## Who knows what?

| Participant | Information or responsibility |
|---|---|
| Customer and merchant | Initiate a purchase. The test harness supplies the inputs for them. |
| Wallet, called PayPay in code | Knows the account, raw amounts, days, secret receipt data and which customer a payment handle identifies. Makes the proofs. |
| Verifier, for example the Singapore network | Knows its request, current amount, date, rule, list sizes, evidence and decision. Checks the package and signs the new state. |
| Operator | Publishes which verifier keys and limits are recognized. Maintains a shared record of used entries. |

The most important distinction is between **a true statement about supplied records** and **a complete account of reality**. A receipt can be internally consistent even if the original clerk recorded the wrong amount. Keep that distinction in mind throughout this guide.
