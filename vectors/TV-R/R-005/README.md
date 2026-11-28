# R-005: An ES256 signature that does not verify

Profile reference: section 3.2 step 6.

The first signature is a well-formed ES256 signature by the right key, with `s` in the low half, but over another message. The ML-DSA-65 signature is valid. Every check before step 6 passes and the key is the one the receipt names.

`input/receipt.json` is the receipt and `input/trust.json` is the trust bundle, anchored by `input/pin`; the clock is Unix time 1793534520.

The receipt is `invalid` with `E_SIG_INVALID` as its first fatal check, and the exit code is 1. The expectations are in `../../MANIFEST.json`.

The keys are derived from public seeds and are not production keys.

Licence: CC0-1.0.
