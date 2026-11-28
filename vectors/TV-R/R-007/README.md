# R-007: The ML-DSA-65 signature is removed

Profile reference: section 3.2 step 4.

The receipt carries only the ES256 signature, which is valid, while `sig_policy.signers` lists both algorithms. Removing the post-quantum signature is the downgrade that the signature policy exists to stop.

`input/receipt.json` is the receipt and `input/trust.json` is the trust bundle, anchored by `input/pin`; the clock is Unix time 1793534520.

The receipt is `invalid` with `E_SIG_POLICY_UNMET` as its first fatal check, and the exit code is 1. The expectations are in `../../MANIFEST.json`.

The keys are derived from public seeds and are not production keys.

Licence: CC0-1.0.
