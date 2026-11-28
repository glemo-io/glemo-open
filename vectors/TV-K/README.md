# TV-K: trust bundle vectors

Vectors K-001 to K-007 exercise the acceptance of a trust bundle against the bundle already held. Each vector has `input/current.json` (the held bundle), `input/pin` (the SHA-256 of its payload, the anchor it was accepted against), `input/candidate.json` (the bundle to verify), `input/options.json` (the clock `now` in Unix seconds and the `historical` mode), `expected/` and a `README.md`. Every vector carries `expected/exit_code`: 0 for an accepted candidate, which also carries `expected/payload_hash` and, when it raises one, `expected/warnings`, and 4 for a rejected candidate, which carries `expected/error` with the profile error code.

The keys are derived from public seeds and are not production keys. `GLEMO_WRITE_VECTORS=1 cargo test -p glemo-verify-core --test tv_k` rewrites the directory from the same seeds, byte for byte.

Licence: CC0-1.0.
