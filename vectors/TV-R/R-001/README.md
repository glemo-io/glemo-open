# R-001: A decision receipt that reports MET on two sources

Profile reference: section 9.1, 3.2 steps 1 to 7.

A `decision` receipt of mode `client_runtime` with outcome `MET`. Its evidence has two sources: a TLS session attested by two attestors, one `K` on AWS Nitro of operator `glemo` and one `T` on GCP TDX of operator `neutral-auditor`, and an open finance API read by a `fetcher`. It is the receipt of the profile example with neutral names. The bank signed the decision, and the issuer signed the payload with ES256 and ML-DSA-65. Every check passes.

`input/receipt.json` is the receipt and `input/trust.json` is the trust bundle, anchored by `input/pin`; the clock is Unix time 1793534520.

The receipt is `valid` with no warning of its own, and the exit code is 0. The decision is asserted by `9SUfSHl9mXPPtoRqgjoZlxOHsoZYoJBQeXX_ivkKxxM`. The expectations are in `../../MANIFEST.json`.

The keys are derived from public seeds and are not production keys.

Licence: CC0-1.0.
