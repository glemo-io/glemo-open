# R-046: A decision signature that does not verify

Profile reference: section 3.2 step 4b.

`decision.signature.sig` is a well-formed ES256 signature by the declared decision key but over another message. The issuer signatures are valid and cover the payload as it is.

`input/receipt.json` is the receipt and `input/trust.json` is the trust bundle, anchored by `input/pin`; the clock is Unix time 1793534520.

The receipt is `invalid` with `E_DECISION_SIG_INVALID` as its first fatal check, and the exit code is 1. The expectations are in `../../MANIFEST.json`.

The keys are derived from public seeds and are not production keys.

Licence: CC0-1.0.
