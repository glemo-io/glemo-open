# R-031: A hash algorithm other than sha-256

Profile reference: section 1.2, 3.2 step 3.

The payload says `hash_alg: sha-512`. Version 1 of the profile hashes with SHA-256 only.

`input/receipt.json` is the receipt and `input/trust.json` is the trust bundle, anchored by `input/pin`; the clock is Unix time 1793534520.

The receipt is `invalid` with `E_HASH_ALG` as its first fatal check, and the exit code is 1. The expectations are in `../../MANIFEST.json`.

The keys are derived from public seeds and are not production keys.

Licence: CC0-1.0.
