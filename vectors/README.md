# Glemo conformance vectors

Test vectors for the Glemo Receipt Profile and its verifier, in the layout of section 6.6 of the profile, except that the canonicalization vectors TV-C and the trust bundle vectors TV-K keep their own `expected/` files, described below. Any implementation can run them.

- `MANIFEST.json` lists every vector with the result, the first fatal code, the warnings and the exit code that the profile requires. The expectations are written from the profile text and not copied from the output of a verifier. `result` is `valid`, `invalid`, `indeterminate` or `trust_error`, and `glemo-verify vectors run` compares the result of each report with it and refuses a manifest whose entry has no `result` or has one that is none of these. A vector that this version of the verifier does not yet cover is listed as deferred, with the feature that will cover it.
- `TV-C` holds the canonicalization vectors C-001 to C-005, `TV-K` the trust bundle vectors K-001 to K-007 and `TV-R` the receipt vectors R-001 to R-047 except R-030 and R-035, and `TV-P` the presentation vectors P-001 to P-013, which show the disclosure rules of step 8 and the key binding rules of step 9, and `TV-S` the status list vectors S-001 to S-026, which show what step 10 does with the status list token of a receipt.
- Each vector is a directory with `input/`, a `README.md` that says what is being tested and the expected outputs in `expected/`: the canonical bytes or the error of a TV-C vector, the exit code and the other expected files of a TV-K vector, and the exit code and the frozen report of a TV-R, TV-P or TV-S vector. `expected/report.json` of a TV-R, TV-P or TV-S vector is the report of the verifier over the inputs of the vector, frozen by the emitter, and a test checks every report against the manifest, which decides where they differ.
- `keys` publishes every test key by label, seed and public JWK. The keys are public and never production keys.
- `fixtures` holds receipts that are not vectors of the profile's list but that the tests use, such as the authorization receipt with its mandate that R-020 leaves out, with the frozen report of the verifier.

Signatures are real: ES256 follows RFC 6979 with a low `s` and ML-DSA-65 is deterministic, so regenerating gives the same bytes.

`cargo run -p glemo-vectors -- check --against vectors` builds the corpus in memory and compares it byte for byte with the emitter's entries here (everything except `LICENSE`), reporting the first file that differs, is missing or is not generated. It writes nothing, and the test suite runs the same comparison.

`generate --out <dir>` writes only into a directory that it creates: it fails, writing nothing, if anything already exists at `<dir>`, even a symbolic link, and it never replaces a file in place. To regenerate this directory after changing the emitter, run from the root of the repository, where `target/vectors-new` does not exist:

```sh
cargo run -p glemo-vectors -- generate --out target/vectors-new
diff -r vectors target/vectors-new
rm -r vectors/README.md vectors/MANIFEST.json vectors/TV-C vectors/TV-K vectors/TV-R vectors/TV-P vectors/TV-S vectors/fixtures vectors/keys
mv target/vectors-new/* vectors/
rmdir target/vectors-new
cargo run -p glemo-vectors -- check --against vectors
```

Review the diff before replacing anything: besides the intended change it should show only that `LICENSE` is in `vectors` alone. The `rm` and `mv` steps keep `LICENSE`. `glemo-vectors --help` says the same.

Licence: CC0-1.0, see `LICENSE`.
