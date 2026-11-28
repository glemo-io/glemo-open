# K-006: A key whose alg differs from the header

Profile reference: Section 3.1.2: the second signature names the ES256 root key under alg ML-DSA-65, and a verifier must not derive the algorithm from the key.

`input/current.json` is the bundle already held and `input/pin` is the unpadded base64url SHA-256 of its payload, the anchor it was accepted against. `input/candidate.json` is the bundle to verify with the clock and mode of `input/options.json`.

The candidate is rejected with `E_ALG_MISMATCH`: `expected/error` holds the code and `expected/exit_code` is 4, the exit code of a trust error.

The keys are derived from public seeds and are not production keys.

Licence: CC0-1.0.
