# S-003: The entry of the receipt reads SUSPENDED

Profile reference: section 3.2 step 10, 3.7, 5.5.

As S-001, except that the two bits of the entry of the receipt read SUSPENDED. The list differs from S-001 in those two bits, and so in `lst` and in both signatures, and in nothing else. A suspension is not a revocation, but a verifier that is not told to accept it rejects the receipt with `E_STATUS_SUSPENDED`.

`input/receipt.json` is the receipt and `input/trust.json` is the trust bundle, anchored by `input/pin`; the clock is Unix time 1793543400. `input/status-list.json` is the status list token that covers the receipt, in the JWS General form.

The receipt is `invalid` with `E_STATUS_SUSPENDED` as its first fatal check, and the exit code is 1. The expectations are in `../../MANIFEST.json`.

The keys are derived from public seeds and are not production keys.

Licence: CC0-1.0.
