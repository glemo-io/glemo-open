# K-002: A bundle signed by keys that are not root keys

Profile reference: Section 3.3.2 rule (a): the candidate carries a valid ES256 and a valid ML-DSA-65 signature, but the keys are not in the root_keys of the held bundle.

`input/current.json` is the bundle already held and `input/pin` is the unpadded base64url SHA-256 of its payload, the anchor it was accepted against. `input/candidate.json` is the bundle to verify with the clock and mode of `input/options.json`.

The candidate is rejected with `E_KEY_UNKNOWN`: `expected/error` holds the code and `expected/exit_code` is 4, the exit code of a trust error.

The keys are derived from public seeds and are not production keys.

Licence: CC0-1.0.
