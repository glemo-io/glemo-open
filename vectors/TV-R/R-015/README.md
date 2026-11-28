# R-015: A higher minor version with a claim the verifier does not know

Profile reference: section 1.4, 1.5, 3.2 step 3.

The payload says `profile: glemo-receipt/1.3` and carries a top-level claim `settlement_hint` that version 1.0 does not define and `crit_claims` does not name. A verifier accepts a higher minor version and ignores what it does not understand.

`input/receipt.json` is the receipt and `input/trust.json` is the trust bundle, anchored by `input/pin`; the clock is Unix time 1793534520.

The receipt is `valid` with no warning of its own, and the exit code is 0. The decision is asserted by `9SUfSHl9mXPPtoRqgjoZlxOHsoZYoJBQeXX_ivkKxxM`. The expectations are in `../../MANIFEST.json`.

The keys are derived from public seeds and are not production keys.

Licence: CC0-1.0.
