# S-005: The entry of the receipt reads CONSUMED

Profile reference: section 3.2 step 10, 3.7, 5.5.

As S-001, except that the two bits of the entry of the receipt read CONSUMED. The list differs from S-001 in those two bits, and so in `lst` and in both signatures, and in nothing else. The entry of a `decision` receipt is never consumed, so step 10 rejects the receipt with `E_STATUS_CONSUMED`.

`input/receipt.json` is the receipt and `input/trust.json` is the trust bundle, anchored by `input/pin`; the clock is Unix time 1793543400. `input/status-list.json` is the status list token that covers the receipt, in the JWS General form.

The receipt is `invalid` with `E_STATUS_CONSUMED` as its first fatal check, and the exit code is 1. The expectations are in `../../MANIFEST.json`.

The keys are derived from public seeds and are not production keys.

Licence: CC0-1.0.
