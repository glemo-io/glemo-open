# K-001: A valid bundle

Profile reference: Section 3.3.2: version 18 is signed by both root keys of the held bundle, is not expired and lasts 90 days.

`input/current.json` is the bundle already held and `input/pin` is the unpadded base64url SHA-256 of its payload, the anchor it was accepted against. `input/candidate.json` is the bundle to verify with the clock and mode of `input/options.json`.

The candidate is accepted: `expected/exit_code` is 0 and `expected/payload_hash` is the unpadded base64url SHA-256 of its payload, which is the hash of a `key:bundle` leaf.

The keys are derived from public seeds and are not production keys.

Licence: CC0-1.0.
