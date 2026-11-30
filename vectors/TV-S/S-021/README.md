# S-021: A list issued before the receipt

Profile reference: section 3.2 step 10, 3.7, 5.5.

A list issued half an hour before the receipt, whose entry for the receipt reads INVALID, at the clock of the vectors of TV-R, two minutes after the `iat` of the receipt: the list is neither stale nor expired. It was issued before the receipt got its index, so it says nothing of the receipt, whatever the entry reads, and the state is `unknown`. The receipt is valid with no state: the check `status` is skipped with `W_STATUS_UNKNOWN`. A verifier that reads the entry rejects it.

`input/receipt.json` is the receipt and `input/trust.json` is the trust bundle, anchored by `input/pin`; the clock is Unix time 1793534520. `input/status-list.json` is the status list token that covers the receipt, in the JWS General form.

The receipt is `valid` with no warning of its own, and the exit code is 0. The decision is asserted by `9SUfSHl9mXPPtoRqgjoZlxOHsoZYoJBQeXX_ivkKxxM`. The expectations are in `../../MANIFEST.json`.

The keys are derived from public seeds and are not production keys.

Licence: CC0-1.0.
