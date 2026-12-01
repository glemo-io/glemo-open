# S-022: An expired list read in historical mode

Profile reference: section 3.2 step 10, 3.6, 3.7, 5.5.

The token of S-001 at the clock of S-007, an hour after its `exp`, with `historical` set (`--historical` on the command line). In historical mode an expired list is used as a record of its date: the state is read, VALID as of the `iat` of the list, and the report carries `W_STATUS_STALE`.

`input/receipt.json` is the receipt and `input/trust.json` is the trust bundle, anchored by `input/pin`; the clock is Unix time 1793631600 and `historical` is set. `input/status-list.json` is the status list token that covers the receipt, in the JWS General form.

The receipt is `valid` with the warning `W_STATUS_STALE`, and the exit code is 0. The decision is asserted by `9SUfSHl9mXPPtoRqgjoZlxOHsoZYoJBQeXX_ivkKxxM`. The expectations are in `../../MANIFEST.json`.

The keys are derived from public seeds and are not production keys.

Licence: CC0-1.0.
