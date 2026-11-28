# R-002: A decision receipt that reports NOT_MET with one reason code

Profile reference: section 9.1, 3.2 steps 1 to 7.

As R-001, but the debt ratio is above the limit: the outcome is `NOT_MET` with the reason code `DTI_ABOVE_MAX` from rule `R-104`. A `NOT_MET` receipt is as valid as a `MET` one; the verifier reports who asserted the decision, not whether the subject qualified.

`input/receipt.json` is the receipt and `input/trust.json` is the trust bundle, anchored by `input/pin`; the clock is Unix time 1793534520.

The receipt is `valid` with no warning of its own, and the exit code is 0. The decision is asserted by `9SUfSHl9mXPPtoRqgjoZlxOHsoZYoJBQeXX_ivkKxxM`. The expectations are in `../../MANIFEST.json`.

The keys are derived from public seeds and are not production keys.

Licence: CC0-1.0.
