# Security policy

## Reporting a vulnerability

Report vulnerabilities privately by email to security@glemo.io. Do not open a public issue or pull request for a suspected vulnerability.

Include the affected version or commit, a description of the impact, and a reproduction if you have one. A receipt that the verifier accepts and should reject, or rejects and should accept, is a security issue: attach the receipt and the trust bundle.

We acknowledge reports, agree a disclosure date with the reporter, and credit the reporter in the advisory unless they ask not to be named.

## Scope

In scope:

- The verification core, the format parsers and the command line verifier in this repository.
- The conformance vectors, when a vector is wrong or misleading.
- The CI and release configuration in `.github/`.

Out of scope: vulnerabilities in third-party dependencies that do not affect this code (report those upstream), and the test keys published with the conformance vectors, which are fixed, public and never used in production.

## Supported versions

Only the latest released version receives security fixes. Until the first release, the `main` branch is the only supported version.

## Dependency review

Third-party crates are checked with `cargo vet --locked` against the audit sets imported in `supply-chain/config.toml` (mozilla, google, bytecode-alliance, zcash, isrg and embark-studios). There are no publisher trust entries. A crate passes because an imported set covers it, because a recorded audit covers it, or because of an exemption that carries a note saying why.

The only production dependency of `glemo-formats` is `base64ct`, and it is unaudited. Production dependencies without an audit are listed here, and CI fails if a `safe-to-deploy` exemption is missing from this table, by name and version.

| Crate | Version | Used for | Status |
| --- | --- | --- | --- |
| `base64ct` | 1.8.3 | unpadded base64url decoding | Unaudited. No imported audit set covers this version and none holds a full `safe-to-deploy` audit of an earlier version to review a delta against. The decoder is covered by tests and round-trip properties. |

The other third-party crates in the lockfile are built for tests only and are never linked into the verifier, so their criterion is `safe-to-run`. As of 2026-11-27 eleven of them are covered by imported audit sets (getrandom, num-traits, ppv-lite86, quote, r-efi, rand_chacha, rand_core, rand_xorshift, unarray, wasip2 and wit-bindgen), and the other 24 carry a noted exemption in `supply-chain/config.toml`: autocfg, bitflags, cfg-if, itoa, libc, memchr, proc-macro2, proptest, rand, regex-syntax, ryu-js, serde, serde-transcode, serde_core, serde_derive, serde_jcs, serde_json, serde_json_canonicalizer, syn (two versions), unicode-ident, zerocopy, zerocopy-derive and zmij. One more exemption, for r-efi 5.2.0, covers a version that is not in the lockfile: it is the base of the imported zcash delta audit that covers the r-efi 5.3.0 in use.
