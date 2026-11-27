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

Third-party crates are checked with `cargo vet`. A crate passes when an imported audit set covers it, when its publisher is trusted in `supply-chain/audits.toml` (only publishers that the imported mozilla, isrg and bytecode-alliance sets also trust), or when an audit is recorded. Trust entries expire after one year and must be renewed or replaced by audits.

Production dependencies that no audit covers are listed here. CI fails if a `safe-to-deploy` exemption is missing from this list.

| Crate | Version | Used for | Status |
| --- | --- | --- | --- |
| `base64ct` | 1.8.3 | unpadded base64url decoding | Unaudited. No imported audit covers it and no base audit exists to review a delta against. The decoder is covered by tests and round-trip properties. |

Dependencies used only to build tests carry a `safe-to-run` exemption with a note in `supply-chain/config.toml`. They are not linked into the verifier.
