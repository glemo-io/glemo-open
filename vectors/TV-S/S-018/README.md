# S-018: A list older than status_max_age and inside its ttl

Profile reference: section 3.2 step 10, 3.7, 5.5.

The token of S-001 at the clock of S-001, with `status_max_age` of 900 seconds in `input/options.json` (`--status-max-age` on the command line). The list is 1800 seconds old, so it is inside its `ttl` of 3600 and beyond the limit that the option sets, which rules over the `ttl`. The receipt is valid with the warning `W_STATUS_STALE`, and the state is still read, VALID as of the `iat` of the list.

`input/receipt.json` is the receipt and `input/trust.json` is the trust bundle, anchored by `input/pin`; the clock is Unix time 1793543400 and `status_max_age` is 900 seconds. `input/status-list.json` is the status list token that covers the receipt, in the JWS General form.

The receipt is `valid` with the warning `W_STATUS_STALE`, and the exit code is 0. The decision is asserted by `9SUfSHl9mXPPtoRqgjoZlxOHsoZYoJBQeXX_ivkKxxM`. The expectations are in `../../MANIFEST.json`.

The keys are derived from public seeds and are not production keys.

Licence: CC0-1.0.
