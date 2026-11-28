# R-022: The api mode with the trust level cryptographic

Profile reference: section 2.6.5, 3.2 step 3.

The second source is read in `api` mode, whose trust level is `operational`, but the receipt claims `cryptographic`. The table of section 2.6.5 does not allow that combination.

`input/receipt.json` is the receipt and `input/trust.json` is the trust bundle, anchored by `input/pin`; the clock is Unix time 1793534520.

The receipt is `invalid` with `E_TRUST_LEVEL_INCONSISTENT` as its first fatal check, and the exit code is 1. The expectations are in `../../MANIFEST.json`.

The keys are derived from public seeds and are not production keys.

Licence: CC0-1.0.
