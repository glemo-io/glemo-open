# R-042: The decision key has no decision-signer purpose in the trust bundle

Profile reference: section 3.2 step 4b.

The decision is signed by `decider/bank-a`, and the signature is valid. In the trust bundle that key is listed only as a witness key and not among the keys of the bank's operator `operator-bank-a`, so it has no decision-signer purpose.

`input/receipt.json` is the receipt and `input/trust.json` is the trust bundle, anchored by `input/pin`; the clock is Unix time 1793534520.

The receipt is `invalid` with `E_DECISION_KEY_UNKNOWN` as its first fatal check, and the exit code is 1. The expectations are in `../../MANIFEST.json`.

The keys are derived from public seeds and are not production keys.

Licence: CC0-1.0.
