# R-012: A protected header with a crit entry nobody understands

Profile reference: section 2.2, 3.2 step 2.

The first protected header lists `com.example.ext` in `crit` and carries it, as RFC 7515 section 4.1.11 requires. No version of the profile defines it, so the verifier cannot process the receipt. The signature is valid over the header.

`input/receipt.json` is the receipt and `input/trust.json` is the trust bundle, anchored by `input/pin`; the clock is Unix time 1793534520.

The receipt is `invalid` with `E_CRIT_UNSUPPORTED` as its first fatal check, and the exit code is 1. The expectations are in `../../MANIFEST.json`.

The keys are derived from public seeds and are not production keys.

Licence: CC0-1.0.
