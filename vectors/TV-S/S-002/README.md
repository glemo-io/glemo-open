# S-002: The entry of the receipt reads INVALID

Profile reference: section 3.2 step 10, 3.7, 5.5.

As S-001, except that the two bits of the entry of the receipt read INVALID, which is how the issuer revokes a receipt. The list differs from S-001 in those two bits, and so in `lst` and in both signatures, and in nothing else. Step 10 rejects the receipt with `E_STATUS_INVALID`; the report keeps the state and its date.

`input/receipt.json` is the receipt and `input/trust.json` is the trust bundle, anchored by `input/pin`; the clock is Unix time 1793543400. `input/status-list.json` is the status list token that covers the receipt, in the JWS General form.

The receipt is `invalid` with `E_STATUS_INVALID` as its first fatal check, and the exit code is 1. The expectations are in `../../MANIFEST.json`.

The keys are derived from public seeds and are not production keys.

Licence: CC0-1.0.
