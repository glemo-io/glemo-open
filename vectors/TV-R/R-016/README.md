# R-016: An iat in the future beyond the skew

Profile reference: section 3.2 step 7.

The receipt is valid, and the clock in `input/options.json` is 400 seconds before its `iat`, which is beyond the 300 seconds of skew.

`input/receipt.json` is the receipt and `input/trust.json` is the trust bundle, anchored by `input/pin`; the clock is Unix time 1793534000.

The receipt is `invalid` with `E_TIME_IAT_FUTURE` as its first fatal check, and the exit code is 1. The expectations are in `../../MANIFEST.json`.

The keys are derived from public seeds and are not production keys.

Licence: CC0-1.0.
