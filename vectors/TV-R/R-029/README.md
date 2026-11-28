# R-029: A key revoked after iat, with strict revocation

Profile reference: section 3.2 step 5, 3.5.

The inputs of R-028 with `strict_revocation` set, which turns the warning into a failure. The registry has no code of its own for it, so the failure is `E_KEY_REVOKED`.

`input/receipt.json` is the receipt and `input/trust.json` is the trust bundle, anchored by `input/pin`; the clock is Unix time 1793624500 and `strict_revocation` is set.

The receipt is `invalid` with `E_KEY_REVOKED` as its first fatal check, and the exit code is 1. The expectations are in `../../MANIFEST.json`.

The keys are derived from public seeds and are not production keys.

Licence: CC0-1.0.
