# S-023: A list issued after the clock

Profile reference: section 3.2 step 10, 5.5.

The token of S-001 at a clock ten minutes before its `iat`, which is twice `max_skew`. A list from the future is not evidence of anything, so step 10 rejects the token with `E_STATUS_TOKEN`.

`input/receipt.json` is the receipt and `input/trust.json` is the trust bundle, anchored by `input/pin`; the clock is Unix time 1793541000. `input/status-list.json` is the status list token that covers the receipt, in the JWS General form.

The receipt is `invalid` with `E_STATUS_TOKEN` as its first fatal check, and the exit code is 1. The expectations are in `../../MANIFEST.json`.

The keys are derived from public seeds and are not production keys.

Licence: CC0-1.0.
