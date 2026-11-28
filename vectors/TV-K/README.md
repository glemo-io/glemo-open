# TV-K: trust bundle vectors

Vectors K-001 to K-007 exercise the acceptance of a trust bundle against the bundle already held. Each vector has `input/current.json` (the held bundle), `input/pin` (the SHA-256 of its payload, the anchor it was accepted against), `input/candidate.json` (the bundle to verify), `input/options.json` (the clock `now` in Unix seconds and the `historical` mode), `expected/` and a `README.md`, and an entry in `../MANIFEST.json`. Every vector carries `expected/exit_code`: 0 for an accepted candidate, which also carries `expected/payload_hash` and, when it raises one, `expected/warnings`, and 4 for a rejected candidate, which carries `expected/error` with the profile error code.

The keys are derived from public seeds and are not production keys; `../keys` publishes them. Regenerating from the same seeds gives the same bytes; `../README.md` says how to check the directory and how to regenerate it.

Licence: CC0-1.0.
