# R-025: An ES256 signature with a high s

Profile reference: section 3.1.1 step 6, 3.2 step 6.

The first signature is `(r, n - s)` for a valid signature `(r, s)`, so it is a valid ECDSA signature, but `s` is in the upper half of the group order. The profile rejects it to rule out the trivial malleability of ECDSA.

`input/receipt.json` is the receipt and `input/trust.json` is the trust bundle, anchored by `input/pin`; the clock is Unix time 1793534520.

The receipt is `invalid` with `E_SIG_HIGH_S` as its first fatal check, and the exit code is 1. The expectations are in `../../MANIFEST.json`.

The keys are derived from public seeds and are not production keys.

Licence: CC0-1.0.
