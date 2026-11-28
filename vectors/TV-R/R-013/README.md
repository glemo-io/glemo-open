# R-013: A crit_claims entry nobody understands

Profile reference: section 1.5, 3.2 step 3.

The payload names `future_claim` in `crit_claims` and carries it. A verifier that does not understand a claim named there must fail, because the meaning of the receipt may depend on it.

`input/receipt.json` is the receipt and `input/trust.json` is the trust bundle, anchored by `input/pin`; the clock is Unix time 1793534520.

The receipt is `invalid` with `E_CRIT_UNSUPPORTED` as its first fatal check, and the exit code is 1. The expectations are in `../../MANIFEST.json`.

The keys are derived from public seeds and are not production keys.

Licence: CC0-1.0.
