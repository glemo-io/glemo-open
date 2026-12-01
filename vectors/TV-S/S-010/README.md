# S-010: A list of one bit per entry

Profile reference: section 3.2 step 10, 5.5.

As S-001, except that `status_list.bits` is 1 and not 2; `lst` is the list of S-001 as it is. The profile reads statuses of two bits only, because it has four states, so the token is rejected with `E_STATUS_TOKEN`. The list differs from S-001 in `bits` and in both signatures and in nothing else.

`input/receipt.json` is the receipt and `input/trust.json` is the trust bundle, anchored by `input/pin`; the clock is Unix time 1793543400. `input/status-list.json` is the status list token that covers the receipt, in the JWS General form.

The receipt is `invalid` with `E_STATUS_TOKEN` as its first fatal check, and the exit code is 1. The expectations are in `../../MANIFEST.json`.

The keys are derived from public seeds and are not production keys.

Licence: CC0-1.0.
