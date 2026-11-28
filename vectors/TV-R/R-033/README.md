# R-033: A required cosigner is missing

Profile reference: section 2.5.8, 3.2 steps 4 and 6.

`sig_policy.cosigners` lists the bank's key with `required: true`, and the receipt carries only the two issuer signatures. The key is the one that the trust bundle lists in its `cosigners` registry with the role `bank`.

`input/receipt.json` is the receipt and `input/trust.json` is the trust bundle, anchored by `input/pin`; the clock is Unix time 1793534520.

The receipt is `invalid` with `E_SIG_POLICY_UNMET` as its first fatal check, and the exit code is 1. The expectations are in `../../MANIFEST.json`.

The keys are derived from public seeds and are not production keys.

Licence: CC0-1.0.
