# NIST ACVP ML-DSA sigVer vectors

`ML-DSA-sigVer-FIPS204-ML-DSA-65-external-pure.json` is derived from the ML-DSA signature verification vector set of the NIST
Automated Cryptographic Validation Protocol server,
[usnistgov/ACVP-Server](https://github.com/usnistgov/ACVP-Server/tree/a7f283cdc87d2d6dd93c1bac59e5622c5f9f8324/gen-val/json-files/ML-DSA-sigVer-FIPS204),
commit `a7f283cdc87d2d6dd93c1bac59e5622c5f9f8324` (2026-07-31), files `prompt.json` and `expectedResults.json`.

## What was kept, and why

The set has 12 test groups. Only group 3 is kept: parameter set `ML-DSA-65`, signature interface `external`, pre-hash `pure`.
It is the verification that RFC 9964 assigns to `alg: "ML-DSA-65"`: `ML-DSA.Verify` of FIPS 204 Algorithm 3, with a pure message.

Dropped:

- `ML-DSA-44` and `ML-DSA-87` groups, because `ML-DSA-65` is the only ML-DSA algorithm of the receipt profile.
- `preHash` groups (HashML-DSA), because RFC 9964 section 7.2 does not register them.
- `internal` groups (`ML-DSA.Verify_internal` and the external-mu variant), because no JOSE algorithm uses them.

The file keeps every test of the kept group, 15 of them, with the field names of the source. The only change is that
`testPassed` from `expectedResults.json` is merged into each test, and the other test groups are removed. The JSON is
re-indented.

All 15 tests carry a context between 0 and 255 bytes, and the verdict applies to that context. Twelve are expected to fail.
The three expected to pass (`tcId` 33, 43 and 44) use a non-empty context, so a verifier that always uses the empty
context, as RFC 9964 requires, must reject them. The only test with an empty context (`tcId` 39) is expected to fail.

## Licence

The repository has no licence file. Its README, section License, says that NIST-developed software is provided as a public
service and may be used, copied, distributed and modified, provided the notice is kept and NIST is acknowledged as the
source, and that work of NIST employees is not subject to copyright protection within the United States. These vectors come
from the National Institute of Standards and Technology. This file was changed as described above, on 2026-11-27.
