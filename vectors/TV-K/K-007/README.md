# K-007: A kid that is not the thumbprint of its key

Profile reference: Section 1.6 item 7: the first issuer key is listed under a kid that is not the RFC 7638 thumbprint of its jwk.

`input/current.json` is the bundle already held and `input/pin` is the unpadded base64url SHA-256 of its payload, the anchor it was accepted against. `input/candidate.json` is the bundle to verify with the clock and mode of `input/options.json`.

The candidate is rejected with `E_KEY_UNKNOWN`: `expected/error` holds the code and `expected/exit_code` is 4, the exit code of a trust error.

The keys are derived from public seeds and are not production keys.

Licence: CC0-1.0.
