# P-001: Every disclosure presented: the claims in full

Profile reference: section 3.2 step 8.

A `decision` receipt presented with all four of its disclosures: the annual income, the monthly debt and the average balance of its selectors, and the pseudonym `sub`. Step 8 verifies each against a digest of the payload and puts the values in the claims of the report, which show the three selector values and `sub`.

`input/receipt.json` is the receipt and `input/trust.json` is the trust bundle, anchored by `input/pin`; the clock is Unix time 1793534520.

The receipt is `valid` with no warning of its own, and the exit code is 0. The decision is asserted by `9SUfSHl9mXPPtoRqgjoZlxOHsoZYoJBQeXX_ivkKxxM`. The expectations are in `../../MANIFEST.json`.

The keys are derived from public seeds and are not production keys.

Licence: CC0-1.0.
