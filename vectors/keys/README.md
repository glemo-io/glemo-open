# Test keys

Every signature in the vectors is made with a key from this list. The keys are public and are never used in production.

`seeds.json` lists them by label. The `seed` of a key is the SHA-256 of `glemo-test-seed/` followed by its label, and from it everything else follows:

- ES256 and ES384: the seed is the private scalar, big-endian and left-padded with zeros to 32 bytes for P-256 and to 48 bytes for P-384. Signatures follow RFC 6979, and ES256 signatures have a low `s`.
- ML-DSA-65: the seed is the 32-byte seed `xi` of FIPS 204 key generation. Signatures are the deterministic variant with the empty context.

`jwk` is the public key as the trust bundles carry it and `kid` is its RFC 7638 thumbprint with SHA-256. For an ML-DSA-65 key (`kty` `AKP`) the thumbprint covers `alg`, `kty` and `pub`, as RFC 9964 says.

`cargo run -p glemo-vectors -- generate --out vectors` rewrites the directory.

Licence: CC0-1.0.
