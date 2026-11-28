# R-047: A third signature that is the decider's

Profile reference: section 2.1, 2.5.3, 3.2 step 4.

The receipt carries a third entry in `signatures`, a valid ES256 signature by the bank's decision key over the receipt. The decision signature belongs in the payload, so the receipt carries a signature that `sig_policy` does not list. Step 4 of section 3.2 names `E_SIG_UNEXPECTED` for a signature beyond the signers that no cosigner explains, while the list of vectors in section 6.6 names `E_SIG_POLICY_UNMET` for this receipt; the vector follows the list.

`input/receipt.json` is the receipt and `input/trust.json` is the trust bundle, anchored by `input/pin`; the clock is Unix time 1793534520.

The receipt is `invalid` with `E_SIG_POLICY_UNMET` as its first fatal check, and the exit code is 1. The expectations are in `../../MANIFEST.json`.

The keys are derived from public seeds and are not production keys.

Licence: CC0-1.0.
