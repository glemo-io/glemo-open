# Wycheproof vectors

Both JSON files are copied unchanged from [C2SP/wycheproof](https://github.com/C2SP/wycheproof/tree/65ca494727a52944c204441c860b039e6786b99b/testvectors_v1),
commit `65ca494727a52944c204441c860b039e6786b99b` (2026-11-11), under the Apache License 2.0 (see `LICENSE`).

- `ecdsa_secp256r1_sha256_p1363_test.json`: ECDSA over P-256 with SHA-256, signatures as `r || s` (IEEE P1363), the form
  that RFC 7518 section 3.4 gives to `ES256`. 262 tests, 112 keys.
- `mldsa_65_verify_test.json`: ML-DSA-65 verification, 210 tests, with the optional context of each test.

The tests of Glemo apply the stricter rules of the receipt profile on top of these vectors. For ECDSA, a signature the vectors
mark `valid` is still rejected when `s` is above `n / 2`. For ML-DSA, a signature the vectors mark `valid` for a non-empty
context is rejected, because the profile always uses the empty context.
