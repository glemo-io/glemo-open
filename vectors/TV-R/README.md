# TV-R: receipt vectors

Vectors R-001 to R-047 of the receipt profile, except the two that other slices own: R-030 needs a log inclusion receipt and R-035 belongs to the mandate profile. They are listed in `../MANIFEST.json` as deferred. The vectors here exercise steps 1 to 7 and step 15 of the verification algorithm of section 3.2.

Each vector has `expected/exit_code` (the exit code of the manifest) and `input/receipt.json` (the receipt), `input/trust.json` (the trust bundle), `input/pin` (the unpadded base64url SHA-256 of the payload of the trust bundle, the anchor the bundle is accepted against), `input/options.json` (the clock `now` in Unix seconds, `max_skew`, `historical` and `strict_revocation`) and, when the vector needs it, `input/prev.json` (the previous receipt). Its `README.md` says what makes the receipt differ from a valid one.

Every negative vector fails the one check that it names and is otherwise well-formed: signatures that are meant to be valid are made for real, with ES256 (RFC 6979, low `s`) and ML-DSA-65 (the deterministic variant) from the public seeds in `../keys`. The expected result, first fatal code, warnings and exit code of each vector are in `../MANIFEST.json`. The expected report of a vector, `expected/report.json`, is added with the verifier that produces it, and what the verifier reports is checked against the manifest, not the other way round.

The issuer keys are valid from 2026-10-02 to 2027-11-01 and every receipt is issued at 2026-11-01 12:00:00 UTC; the clock of a vector is in its `input/options.json`.

Regenerating gives the same bytes; `../README.md` says how to check the directory and how to regenerate it.

Licence: CC0-1.0.
