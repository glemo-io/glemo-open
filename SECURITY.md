# Security policy

## Reporting a vulnerability

Report vulnerabilities privately through GitHub: open the repository's **Security** tab and choose **Report a vulnerability**. Do not open a public issue or pull request for a suspected vulnerability.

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
