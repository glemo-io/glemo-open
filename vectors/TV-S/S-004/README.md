# S-004: A suspension that the verifier accepts

Profile reference: section 3.2 step 10, 3.7, 5.5.

The list of S-003, verified with `accept_suspended` in `input/options.json` (`--accept-suspended` on the command line). The receipt is valid and carries the warning `W_STATUS_SUSPENDED`, and the report still says that the state is `suspended` as of the `iat` of the list.

`input/receipt.json` is the receipt and `input/trust.json` is the trust bundle, anchored by `input/pin`; the clock is Unix time 1793543400 and `accept_suspended` is set. `input/status-list.json` is the status list token that covers the receipt, in the JWS General form.

The receipt is `valid` with the warning `W_STATUS_SUSPENDED`, and the exit code is 0. The decision is asserted by `9SUfSHl9mXPPtoRqgjoZlxOHsoZYoJBQeXX_ivkKxxM`. The expectations are in `../../MANIFEST.json`.

The keys are derived from public seeds and are not production keys.

Licence: CC0-1.0.
