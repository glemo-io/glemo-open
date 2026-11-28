# R-014: Another major version of the profile

Profile reference: section 1.4, 3.2 step 3.

The payload says `profile: glemo-receipt/2.0`. A verifier of version 1 rejects another major version, and nothing else about the receipt is looked at.

`input/receipt.json` is the receipt and `input/trust.json` is the trust bundle, anchored by `input/pin`; the clock is Unix time 1793534520.

The receipt is `invalid` with `E_PROFILE_UNSUPPORTED` as its first fatal check, and the exit code is 1. The expectations are in `../../MANIFEST.json`.

The keys are derived from public seeds and are not production keys.

Licence: CC0-1.0.
