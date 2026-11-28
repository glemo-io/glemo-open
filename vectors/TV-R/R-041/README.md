# R-041: A declared decision signer without a decision signature

Profile reference: section 2.5.3, 3.2 step 4b.

`sig_policy.decision_signer` is declared with `required: true` and `decision.signed_by` names it, but the decision has no `signature`.

`input/receipt.json` is the receipt and `input/trust.json` is the trust bundle, anchored by `input/pin`; the clock is Unix time 1793534520.

The receipt is `invalid` with `E_DECISION_SIGNER_MISSING` as its first fatal check, and the exit code is 1. The expectations are in `../../MANIFEST.json`.

The keys are derived from public seeds and are not production keys.

Licence: CC0-1.0.
