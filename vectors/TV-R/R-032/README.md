# R-032: A receipt object of more than 256 KiB

Profile reference: section 2.8, 3.2 step 1.

The object is a valid receipt plus an unprotected header member of 262,144 characters, which makes it larger than 256 KiB (262,144 bytes). The size is checked before anything is parsed.

`input/receipt.json` is the receipt and `input/trust.json` is the trust bundle, anchored by `input/pin`; the clock is Unix time 1793534520.

The receipt is `invalid` with `E_SIZE` as its first fatal check, and the exit code is 1. The expectations are in `../../MANIFEST.json`.

The keys are derived from public seeds and are not production keys.

Licence: CC0-1.0.
