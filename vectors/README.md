# Glemo conformance vectors

Test vectors for the Glemo Receipt Profile and its verifier, in the layout of section 6.6 of the profile. Any implementation can run them.

- `MANIFEST.json` lists every vector with the result, the first fatal code, the warnings and the exit code that the profile requires. The expectations are written from the profile text and not copied from the output of a verifier. A vector that another slice of the verifier owns is listed as deferred.
- `TV-C` holds the canonicalization vectors C-001 to C-005, `TV-K` the trust bundle vectors K-001 to K-007 and `TV-R` the receipt vectors R-001 to R-047 except R-030 and R-035.
- Each vector is a directory with `input/`, a `README.md` that says what is being tested and the expected outputs in `expected/`: the canonical bytes or the error of a TV-C vector, the exit code and the other expected files of a TV-K vector, and the exit code of a TV-R vector. `expected/report.json` of a TV-R vector arrives with the verifier report, and the report is checked against the manifest.
- `keys` publishes every test key by label, seed and public JWK. The keys are public and never production keys.
- `fixtures` holds receipts that are not vectors of the profile's list but that the tests use, such as the authorization receipt with its mandate that R-020 leaves out.

Signatures are real: ES256 follows RFC 6979 with a low `s` and ML-DSA-65 is deterministic, so regenerating gives the same bytes. `cargo run -p glemo-vectors -- generate --out vectors` rewrites everything except this licence file, and a test fails if what is committed differs from what it writes.

Licence: CC0-1.0, see `LICENSE`.
