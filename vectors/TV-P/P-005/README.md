# P-005: A disclosure that names a claim in the clear

Profile reference: section 3.2 step 8.

A disclosure that names `aud`, a claim that is in the clear in the payload. A disclosed claim must not collide with one that is not hidden, so step 8 rejects it with `E_DISCLOSURE_COLLISION`.

`input/receipt.json` is the receipt and `input/trust.json` is the trust bundle, anchored by `input/pin`; the clock is Unix time 1793534520.

The receipt is `invalid` with `E_DISCLOSURE_COLLISION` as its first fatal check, and the exit code is 1. The expectations are in `../../MANIFEST.json`.

The keys are derived from public seeds and are not production keys.

Licence: CC0-1.0.
