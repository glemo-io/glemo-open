# P-013: Decoy digests present

Profile reference: section 3.2 step 8.

A receipt with eight decoy digests, in the top-level `_sd` and in the `_sd` of each selector, that no disclosure matches; all four disclosures are presented. A decoy hides how many claims can be disclosed and is not an error: the receipt is valid and the claims of the report carry no `_sd`.

`input/receipt.json` is the receipt and `input/trust.json` is the trust bundle, anchored by `input/pin`; the clock is Unix time 1793534520.

The receipt is `valid` with no warning of its own, and the exit code is 0. The decision is asserted by `9SUfSHl9mXPPtoRqgjoZlxOHsoZYoJBQeXX_ivkKxxM`. The expectations are in `../../MANIFEST.json`.

The keys are derived from public seeds and are not production keys.

Licence: CC0-1.0.
