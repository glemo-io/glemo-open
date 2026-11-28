# R-018: An expired receipt in operational mode

Profile reference: section 3.2 step 7, 3.6.

The receipt is valid, and the clock is 301 seconds after its `exp`, which is beyond the skew. In operational mode an expired assertion is fatal.

`input/receipt.json` is the receipt and `input/trust.json` is the trust bundle, anchored by `input/pin`; the clock is Unix time 1796126701.

The receipt is `invalid` with `E_TIME_EXP` as its first fatal check, and the exit code is 1. The expectations are in `../../MANIFEST.json`.

The keys are derived from public seeds and are not production keys.

Licence: CC0-1.0.
