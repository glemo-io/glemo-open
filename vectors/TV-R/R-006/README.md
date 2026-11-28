# R-006: An ML-DSA-65 signature that does not verify

Profile reference: section 3.2 step 6.

The second signature is a well-formed ML-DSA-65 signature by the right key, but over another message. The ES256 signature is valid. Both signatures are verified, so the receipt is rejected although the classical signature holds.

`input/receipt.json` is the receipt and `input/trust.json` is the trust bundle, anchored by `input/pin`; the clock is Unix time 1793534520.

The receipt is `invalid` with `E_SIG_INVALID` as its first fatal check, and the exit code is 1. The expectations are in `../../MANIFEST.json`.

The keys are derived from public seeds and are not production keys.

Licence: CC0-1.0.
