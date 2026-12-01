# S-006: A list older than its ttl

Profile reference: section 3.2 step 10, 3.7, 5.5.

The list of S-001 at a clock two hours after its `iat`, which is twice its `ttl` of one hour and a day before its `exp`: the list is stale and has not expired. The receipt is valid with the warning `W_STATUS_STALE`, and the report still reads the state, VALID, as of the `iat` of the list.

`input/receipt.json` is the receipt and `input/trust.json` is the trust bundle, anchored by `input/pin`; the clock is Unix time 1793548800. `input/status-list.json` is the status list token that covers the receipt, in the JWS General form.

The receipt is `valid` with the warning `W_STATUS_STALE`, and the exit code is 0. The decision is asserted by `9SUfSHl9mXPPtoRqgjoZlxOHsoZYoJBQeXX_ivkKxxM`. The expectations are in `../../MANIFEST.json`.

The keys are derived from public seeds and are not production keys.

Licence: CC0-1.0.
