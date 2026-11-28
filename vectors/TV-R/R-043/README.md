# R-043: The issuer scope includes decision in client_runtime mode

Profile reference: section 2.5.8, 3.2 step 4b.

`sig_policy.issuer_scope` lists `decision`, which would make the issuer assert a decision that the bank signed.

`input/receipt.json` is the receipt and `input/trust.json` is the trust bundle, anchored by `input/pin`; the clock is Unix time 1793534520.

The receipt is `invalid` with `E_ISSUER_SCOPE` as its first fatal check, and the exit code is 1. The expectations are in `../../MANIFEST.json`.

The keys are derived from public seeds and are not production keys.

Licence: CC0-1.0.
