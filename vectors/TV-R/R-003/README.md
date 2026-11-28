# R-003: A decision receipt that reports NOT_CHECKABLE

Profile reference: section 2.5.3, 3.2 steps 1 to 7.

The outcome is `NOT_CHECKABLE` with the reason code `SOURCE_UNAVAILABLE`, which section 2.5.3 requires for that outcome, and the decision mode is `evidence`, the other mode in which the bank signs the decision. The receipt is signed and registered like any other: the absence of a receipt is never a result.

`input/receipt.json` is the receipt and `input/trust.json` is the trust bundle, anchored by `input/pin`; the clock is Unix time 1793534520.

The receipt is `valid` with no warning of its own, and the exit code is 0. The decision is asserted by `9SUfSHl9mXPPtoRqgjoZlxOHsoZYoJBQeXX_ivkKxxM`. The expectations are in `../../MANIFEST.json`.

The keys are derived from public seeds and are not production keys.

Licence: CC0-1.0.
