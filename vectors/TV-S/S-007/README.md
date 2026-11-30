# S-007: A list that has expired, with require_status

Profile reference: section 3.2 step 10, 3.7, 3.8, 5.5.

The list of S-001 at a clock an hour after its `exp`, which is beyond `max_skew`, with `require_status` in `input/options.json` (`--require-status` on the command line). An expired list says nothing of the state now, so the verifier reads none: the state in `status` is `unknown` and has no `as_of`, the report carries `W_STATUS_STALE` and `W_STATUS_UNKNOWN`, and the result is `indeterminate` with exit code 2.

`input/receipt.json` is the receipt and `input/trust.json` is the trust bundle, anchored by `input/pin`; the clock is Unix time 1793631600 and `require_status` is set. `input/status-list.json` is the status list token that covers the receipt, in the JWS General form.

The receipt is `indeterminate` with the warning `W_STATUS_STALE` and no fatal check, and the exit code is 2. The expectations are in `../../MANIFEST.json`.

The keys are derived from public seeds and are not production keys.

Licence: CC0-1.0.
