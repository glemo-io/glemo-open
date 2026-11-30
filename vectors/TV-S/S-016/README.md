# S-016: accept_suspended does not accept a CONSUMED entry

Profile reference: section 3.2 step 10, 3.7, 5.5.

The list of S-005, whose entry reads CONSUMED, verified with `accept_suspended`. The option accepts a suspension and nothing else, so step 10 still rejects the receipt with `E_STATUS_CONSUMED`.

`input/receipt.json` is the receipt and `input/trust.json` is the trust bundle, anchored by `input/pin`; the clock is Unix time 1793543400 and `accept_suspended` is set. `input/status-list.json` is the status list token that covers the receipt, in the JWS General form.

The receipt is `invalid` with `E_STATUS_CONSUMED` as its first fatal check, and the exit code is 1. The expectations are in `../../MANIFEST.json`.

The keys are derived from public seeds and are not production keys.

Licence: CC0-1.0.
