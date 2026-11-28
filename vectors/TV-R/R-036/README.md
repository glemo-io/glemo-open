# R-036: A prev hash that is not the previous receipt

Profile reference: section 2.4, 3.2 step 15.

The receipt names a previous receipt of the same transaction in `prev`, and `input/prev.json` is that receipt, but `prev.payload_hash` is not the SHA-256 of its payload. The receipt is otherwise valid, so the mismatch is a warning.

`input/receipt.json` is the receipt and `input/trust.json` is the trust bundle, anchored by `input/pin`; the clock is Unix time 1793534520. `input/prev.json` is the previous receipt.

The receipt is `valid` with the warning `W_PREV_MISMATCH`, and the exit code is 0. The decision is asserted by `9SUfSHl9mXPPtoRqgjoZlxOHsoZYoJBQeXX_ivkKxxM`. The expectations are in `../../MANIFEST.json`.

The keys are derived from public seeds and are not production keys.

Licence: CC0-1.0.
