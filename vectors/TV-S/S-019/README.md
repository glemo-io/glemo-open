# S-019: An expired list that reads INVALID

Profile reference: section 3.2 step 10, 3.7, 5.5.

The token of S-002, whose entry reads INVALID, at the clock of S-007: an hour after its `exp`, without `require_status`. An expired list says nothing of whether a receipt is valid now, but a revocation is final and the list is still authentic, so step 10 rejects the receipt with `E_STATUS_INVALID`, and the report carries `W_STATUS_STALE` for the age of the list.

`input/receipt.json` is the receipt and `input/trust.json` is the trust bundle, anchored by `input/pin`; the clock is Unix time 1793631600. `input/status-list.json` is the status list token that covers the receipt, in the JWS General form.

The receipt is `invalid` with `E_STATUS_INVALID` as its first fatal check, and the exit code is 1. The expectations are in `../../MANIFEST.json`.

The keys are derived from public seeds and are not production keys.

Licence: CC0-1.0.
