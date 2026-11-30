# TV-R: receipt vectors

Vectors R-001 to R-047 of the receipt profile, except two that this version of the verifier does not yet cover: R-030 needs a log inclusion receipt, which the transparency log provides, and R-035 belongs to the mandate profile. They are listed in `../MANIFEST.json` as deferred. The vectors here exercise steps 1 to 7 and step 15 of the verification algorithm of section 3.2. A receipt that gets past step 7 also goes through step 8, which verifies and applies its disclosures, but no vector here is built to fail step 8: the vectors of `../TV-P` show its rules and those of step 9.

Each vector has `expected/exit_code` (the exit code of the manifest), `expected/report.json` (the report of the verifier, frozen byte for byte) and `input/receipt.json` (the receipt), `input/trust.json` (the trust bundle), `input/pin` (the unpadded base64url SHA-256 of the payload of the trust bundle, the anchor the bundle is accepted against), `input/options.json` (the clock `now` in Unix seconds, `max_skew`, `historical` and `strict_revocation`) and, when the vector needs it, `input/prev.json` (the previous receipt). Its `README.md` says what makes the receipt differ from a valid one.

Every negative vector fails the one check that it names and is otherwise well-formed: signatures that are meant to be valid are made for real, with ES256 (RFC 6979, low `s`) and ML-DSA-65 (the deterministic variant) from the public seeds in `../keys`. The expected result, first fatal code, warnings and exit code of each vector are in `../MANIFEST.json`. The expected report of a vector, `expected/report.json`, is what the verifier of this repository reports for the vector, written by the emitter so that one command reproduces the corpus. It is checked against the manifest, not the other way round: where the two differ the manifest, which was written from the profile text, decides. A valid report lists the warnings `W_STATUS_UNKNOWN` and `W_INCLUSION_UNKNOWN` that the absence of a status list and of an inclusion receipt produces (section 3.8); the manifest leaves those two out of `warnings`, and an invalid report stops at its first failing step and does not reach them.

The issuer keys are valid from 2026-10-02 to 2027-11-01 and every receipt is issued at 2026-11-01 12:00:00 UTC; the clock of a vector is in its `input/options.json`.

Regenerating gives the same bytes; `../README.md` says how to check the directory and how to regenerate it.

Licence: CC0-1.0.
