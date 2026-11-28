# R-021: A decision receipt with a mandate

Profile reference: section 2.5.4, 3.2 step 3.

A `kind: decision` receipt that carries a `mandate` object, which only an authorization receipt may carry.

`input/receipt.json` is the receipt and `input/trust.json` is the trust bundle, anchored by `input/pin`; the clock is Unix time 1793534520.

The receipt is `invalid` with `E_SCHEMA` as its first fatal check, and the exit code is 1. The expectations are in `../../MANIFEST.json`.

The keys are derived from public seeds and are not production keys.

Licence: CC0-1.0.
