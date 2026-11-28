# R-026: A key that expired before iat

Profile reference: section 3.2 step 5.

The receipt is valid, but the trust bundle lists the ES256 key of the issuer with an `exp` one day before the `iat` of the receipt. A key that expired after it signed would be fine; this one had expired when it signed.

`input/receipt.json` is the receipt and `input/trust.json` is the trust bundle, anchored by `input/pin`; the clock is Unix time 1793534520.

The receipt is `invalid` with `E_KEY_NOT_VALID_AT_IAT` as its first fatal check, and the exit code is 1. The expectations are in `../../MANIFEST.json`.

The keys are derived from public seeds and are not production keys.

Licence: CC0-1.0.
