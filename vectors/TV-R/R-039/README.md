# R-039: A client_runtime decision without a decision signer

Profile reference: section 2.5.8, 3.2 step 4b.

The decision has mode `client_runtime`, a `signed_by` and a valid signature, but `sig_policy` does not declare a `decision_signer`. Without the declaration the policy does not say whose decision it is.

`input/receipt.json` is the receipt and `input/trust.json` is the trust bundle, anchored by `input/pin`; the clock is Unix time 1793534520.

The receipt is `invalid` with `E_DECISION_SIGNER_POLICY` as its first fatal check, and the exit code is 1. The expectations are in `../../MANIFEST.json`.

The keys are derived from public seeds and are not production keys.

Licence: CC0-1.0.
