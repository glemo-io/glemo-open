# R-044: A well-formed issuer_verdict decision

Profile reference: section 2.5.3, 3.2 step 4b.

The decision mode is `issuer_verdict`: there is no decision signer and no decision signature, and `issuer_scope` includes `decision`, so the issuer asserts the decision. The mode must not be emitted in version 1, so the verifier accepts the receipt with a warning, and `asserted_by.decision` is the issuer.

`input/receipt.json` is the receipt and `input/trust.json` is the trust bundle, anchored by `input/pin`; the clock is Unix time 1793534520.

The receipt is `valid` with the warning `W_MODE_ISSUER_VERDICT`, and the exit code is 0. The decision is asserted by `https://issuer.glemo.io`. The expectations are in `../../MANIFEST.json`.

The keys are derived from public seeds and are not production keys.

Licence: CC0-1.0.
