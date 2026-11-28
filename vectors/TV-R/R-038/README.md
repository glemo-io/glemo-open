# R-038: A selector path with a wildcard

Profile reference: section 2.7.2, 3.2 step 3.

The path of a selector is `$.accounts[*].balances.average_90d`. The profile admits only `.name` and `[index]` segments, so no path can name more than one value.

`input/receipt.json` is the receipt and `input/trust.json` is the trust bundle, anchored by `input/pin`; the clock is Unix time 1793534520.

The receipt is `invalid` with `E_SCHEMA` as its first fatal check, and the exit code is 1. The expectations are in `../../MANIFEST.json`.

The keys are derived from public seeds and are not production keys.

Licence: CC0-1.0.
