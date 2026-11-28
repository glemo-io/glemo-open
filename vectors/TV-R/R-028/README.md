# R-028: A key revoked after iat, without an inclusion receipt

Profile reference: section 3.2 step 5, 3.5.

The receipt is valid, and the trust bundle lists the ES256 key of the issuer with `revoked_at` one day after the `iat` of the receipt. Without a log entry that orders the receipt before the revocation, the `iat` is only the word of whoever held the key, so the verifier warns.

`input/receipt.json` is the receipt and `input/trust.json` is the trust bundle, anchored by `input/pin`; the clock is Unix time 1793624500.

The receipt is `valid` with the warning `W_KEY_REVOKED_AFTER_IAT`, and the exit code is 0. The decision is asserted by `9SUfSHl9mXPPtoRqgjoZlxOHsoZYoJBQeXX_ivkKxxM`. The expectations are in `../../MANIFEST.json`.

The keys are derived from public seeds and are not production keys.

Licence: CC0-1.0.
