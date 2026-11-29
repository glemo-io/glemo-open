# P-003: A disclosure whose digest is not in the payload

Profile reference: section 3.2 step 8.

A disclosure that the receipt carries and that no digest of the payload matches. Step 8 rejects it with `E_DISCLOSURE_DIGEST`.

`input/receipt.json` is the receipt and `input/trust.json` is the trust bundle, anchored by `input/pin`; the clock is Unix time 1793534520.

The receipt is `invalid` with `E_DISCLOSURE_DIGEST` as its first fatal check, and the exit code is 1. The expectations are in `../../MANIFEST.json`.

The keys are derived from public seeds and are not production keys.

Licence: CC0-1.0.
