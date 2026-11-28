# R-037: A private claim in ext

Profile reference: section 1.5, 3.2 step 3.

The payload carries `ext` with the private claim `com.example.score_band`, named with a reversed domain as section 1.5 requires. Private claims are ignored.

`input/receipt.json` is the receipt and `input/trust.json` is the trust bundle, anchored by `input/pin`; the clock is Unix time 1793534520.

The receipt is `valid` with no warning of its own, and the exit code is 0. The decision is asserted by `9SUfSHl9mXPPtoRqgjoZlxOHsoZYoJBQeXX_ivkKxxM`. The expectations are in `../../MANIFEST.json`.

The keys are derived from public seeds and are not production keys.

Licence: CC0-1.0.
