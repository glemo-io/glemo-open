# K-005: An expired bundle in historical mode

Profile reference: Section 3.3.2 and section 3.6: the same bundle one day after exp is accepted in historical mode with W_BUNDLE_EXPIRED.

`input/current.json` is the bundle already held and `input/pin` is the unpadded base64url SHA-256 of its payload, the anchor it was accepted against. `input/candidate.json` is the bundle to verify with the clock and mode of `input/options.json`.

The candidate is accepted with the warning in `expected/warnings`: `expected/exit_code` is 0 and `expected/payload_hash` is the unpadded base64url SHA-256 of its payload.

The keys are derived from public seeds and are not production keys.

Licence: CC0-1.0.
