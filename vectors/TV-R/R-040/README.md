# R-040: decision.signed_by is not the declared decision signer

Profile reference: section 2.5.3, 3.2 step 4b.

`decision.signed_by` names `decider/bank-a-alt`, another key of the bank in the trust bundle, while `sig_policy.decision_signer` declares `decider/bank-a`. The decision signature is by the declared key and covers the decision as it says.

`input/receipt.json` is the receipt and `input/trust.json` is the trust bundle, anchored by `input/pin`; the clock is Unix time 1793534520.

The receipt is `invalid` with `E_DECISION_SIGNER_MISMATCH` as its first fatal check, and the exit code is 1. The expectations are in `../../MANIFEST.json`.

The keys are derived from public seeds and are not production keys.

Licence: CC0-1.0.
