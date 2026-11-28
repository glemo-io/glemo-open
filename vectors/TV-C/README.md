# TV-C: canonicalization vectors

Vectors C-001 to C-005 exercise strict JSON parsing and RFC 8785 canonicalization. Each vector has `input/payload.json`, `expected/` and a `README.md`, and an entry in `../MANIFEST.json`. Accepted payloads carry `expected/canonical.json`; rejected payloads carry `expected/error` with the profile error code.

The vectors test the canonicalization functions, not a command, so their manifest entries have no exit code.

`cargo run -p glemo-vectors -- generate --out vectors` rewrites the directory.

Licence: CC0-1.0.
