# R-045: A valid client_runtime decision names the bank as the asserter

Profile reference: section 3.2 step 4b.

A receipt with a single two-attestor source and mode `client_runtime`. Everything passes, and `asserted_by.decision` is the thumbprint of the bank's decision key, not the issuer.

`input/receipt.json` is the receipt and `input/trust.json` is the trust bundle, anchored by `input/pin`; the clock is Unix time 1793534520.

The receipt is `valid` with no warning of its own, and the exit code is 0. The decision is asserted by `9SUfSHl9mXPPtoRqgjoZlxOHsoZYoJBQeXX_ivkKxxM`. The expectations are in `../../MANIFEST.json`.

The keys are derived from public seeds and are not production keys.

Licence: CC0-1.0.
