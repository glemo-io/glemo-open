# K-004: An expired bundle in operational mode

Profile reference: Section 3.3.2 rule (c) and section 3.6: one day after exp the bundle is rejected in operational mode.

`input/current.json` is the bundle already held and `input/pin` is the unpadded base64url SHA-256 of its payload, the anchor it was accepted against. `input/candidate.json` is the bundle to verify with the clock and mode of `input/options.json`.

The candidate is rejected with `E_TIME_EXP`: `expected/error` holds the code and `expected/exit_code` is 4, the exit code of a trust error.

The keys are derived from public seeds and are not production keys.

Licence: CC0-1.0.
