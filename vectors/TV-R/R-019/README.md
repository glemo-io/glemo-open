# R-019: An expired receipt in historical mode

Profile reference: section 3.2 step 7, 3.6.

The same clock as R-018 with `historical` set. An expired receipt stays verifiable as a historical record, so `exp` is a warning.

`input/receipt.json` is the receipt and `input/trust.json` is the trust bundle, anchored by `input/pin`; the clock is Unix time 1796126701 and `historical` is set.

The receipt is `valid` with the warning `W_EXPIRED`, and the exit code is 0. The decision is asserted by `9SUfSHl9mXPPtoRqgjoZlxOHsoZYoJBQeXX_ivkKxxM`. The expectations are in `../../MANIFEST.json`.

The keys are derived from public seeds and are not production keys.

Licence: CC0-1.0.
