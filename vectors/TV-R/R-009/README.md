# R-009: The kid is another valid key of the same algorithm

Profile reference: section 2.5.8, 3.2 step 4.

The first signature is made by `issuer/es256-alt`, a second ES256 key of the issuer that the trust bundle lists and that is valid at `iat`, under a header that names that key, so the signature verifies. But `sig_policy.signers[0]` names `issuer/es256`. A signature by another published key of the same algorithm is not the signature the policy requires.

`input/receipt.json` is the receipt and `input/trust.json` is the trust bundle, anchored by `input/pin`; the clock is Unix time 1793534520.

The receipt is `invalid` with `E_SIG_POLICY_UNMET` as its first fatal check, and the exit code is 1. The expectations are in `../../MANIFEST.json`.

The keys are derived from public seeds and are not production keys.

Licence: CC0-1.0.
