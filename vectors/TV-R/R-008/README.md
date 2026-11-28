# R-008: The ES256 signature is replaced by a valid ES384 signature

Profile reference: section 3.1.2, 3.2 step 2.

The first signature is a valid ECDSA P-384 SHA-384 signature under the header `alg: ES384` and the thumbprint of the P-384 key that `keys/seeds.json` lists as `other/es384`. The algorithm is outside the closed list of section 3.1.2, so the verifier rejects it before it tries to verify anything. The ML-DSA-65 signature is valid.

`input/receipt.json` is the receipt and `input/trust.json` is the trust bundle, anchored by `input/pin`; the clock is Unix time 1793534520.

The receipt is `invalid` with `E_ALG_NOT_ALLOWED` as its first fatal check, and the exit code is 1. The expectations are in `../../MANIFEST.json`.

The keys are derived from public seeds and are not production keys.

Licence: CC0-1.0.
