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

## Assurance tooling

`cargo-fuzz` 0.13.2, Kani 0.68.0 and `cargo-mutants` 27.1.0 are developer and CI tools, installed with `cargo install --locked` or from a pinned release, and are never part of a release. The fuzz targets in `fuzz/` are a separate workspace whose dependencies (`libfuzzer-sys`, `arbitrary` and the build-time crates `cc`, `jobserver`, `shlex` and `find-msvc-tools`) are checked by `cargo vet` against `fuzz/supply-chain` at `safe-to-run` and by `cargo deny` with `fuzz/deny.toml`, which also allows the NCSA licence of LLVM's libFuzzer. None of them is linked into the verifier. The README section "Assurance" says what the tools do and do not show.

## Dependency review

Third-party crates are checked with `cargo vet --locked` against the audit sets imported in `supply-chain/config.toml` (mozilla, google, bytecode-alliance, zcash, isrg and embark-studios). There are no publisher trust entries. A crate passes because an imported set covers it, because a recorded audit covers it, or because of an exemption that carries a note saying why.

The command line program `glemo-verify` adds `clap` (with `clap_builder`, `clap_derive`, `clap_lex` and `anstyle`), which are listed below, and `heck`, which an imported audit set covers. Only the `derive`, `error-context`, `help`, `std` and `usage` features of `clap` are enabled, so there is no terminal colour, no suggestion crate and no networking crate in its tree, which a test asserts. The production dependencies of `glemo-formats` and `glemo-verify-core` are `base64ct`, `miniz_oxide` (with `adler2`; only its `with-alloc` feature is enabled, for the zlib stream of a status list token), the RustCrypto implementations of ES256 (`p256`, with `ecdsa`, `sha2` and their dependencies) and of ML-DSA-65 (`ml-dsa`, with `shake`, `keccak` and `module-lattice`), and the crates they pull in. Those without an audit are listed here, and CI fails if a `safe-to-deploy` exemption is missing from this table, by name and version. None of them is audited by this project. Their behaviour is exercised by the signature tests of `glemo-verify-core`: the RFC 7515 and RFC 9964 examples, the NIST ACVP and Wycheproof vectors, and a differential test of `ml-dsa` against `fips204`.

| Crate | Version | Used for | Status |
| --- | --- | --- | --- |
| `adler2` | 2.0.1 | Adler-32 checksum of the zlib stream that miniz_oxide inflates | Unaudited. No imported audit set covers this version. |
| `anstyle` | 1.0.14 | style types of the help text of clap_builder; the `color` feature of clap is not enabled | Unaudited. No imported audit set covers this version. |
| `autocfg` | 1.5.1 | build-time configuration of num-traits | Unaudited. No imported audit set covers this version. |
| `base16ct` | 1.0.0 | constant-time base16 of elliptic-curve and sec1 | Unaudited. No imported audit set covers this version. |
| `base64ct` | 1.8.3 | unpadded base64url decoding | Unaudited. No imported audit set covers this version and none holds a full `safe-to-deploy` audit of an earlier version to review a delta against. The decoder is covered by tests and round-trip properties. |
| `block-buffer` | 0.12.1 | block buffering of digest | Unaudited. No imported audit set covers this version. |
| `cfg-if` | 1.0.5 | conditional compilation in keccak and sha2 | Unaudited. No imported audit set covers this version. |
| `clap` | 4.6.10 | command line parsing of `glemo-verify`; only the `derive`, `error-context`, `help`, `std` and `usage` features are enabled | Unaudited. No imported audit set covers this version. |
| `clap_builder` | 4.6.10 | argument parser of clap | Unaudited. No imported audit set covers this version. |
| `clap_derive` | 4.6.9 | the derive macro of clap, run at build time and not linked into the binary | Unaudited. No imported audit set covers this version. |
| `clap_lex` | 1.1.2 | argument lexer of clap_builder | Unaudited. No imported audit set covers this version. |
| `cmov` | 0.5.4 | constant-time conditional moves of ctutils | Unaudited. No imported audit set covers this version. |
| `const-oid` | 0.10.3 | object identifiers of der and digest | Unaudited. No imported audit set covers this version. |
| `cpubits` | 0.1.1 | word size of crypto-bigint | Unaudited. No imported audit set covers this version. |
| `crypto-bigint` | 0.7.11 | integer arithmetic of the P-256 field and scalars | Unaudited. No imported audit set covers this version. |
| `crypto-common` | 0.2.2 | shared traits of digest, elliptic-curve and ml-dsa | Unaudited. No imported audit set covers this version. |
| `ctutils` | 0.4.8 | constant-time utilities of the RustCrypto crates | Unaudited. No imported audit set covers this version. |
| `der` | 0.8.3 | ASN.1 types of ecdsa and sec1 | Unaudited. No imported audit set covers this version. |
| `digest` | 0.11.3 | hash function traits of sha2 and shake | Unaudited. No imported audit set covers this version. |
| `ecdsa` | 0.17.0 | ES256 signature verification | Unaudited. No imported audit set covers this version. |
| `elliptic-curve` | 0.14.3 | curve traits of p256 | Unaudited. No imported audit set covers this version. |
| `ff` | 0.14.0 | finite field traits of p256 | Unaudited. No imported audit set covers this version. |
| `group` | 0.14.0 | group traits of p256 | Unaudited. No imported audit set covers this version. |
| `hmac` | 0.13.0 | dependency of rfc6979, a feature of ecdsa; the verifier does not sign | Unaudited. No imported audit set covers this version. |
| `hybrid-array` | 0.4.15 | fixed-size arrays of the RustCrypto crates | Unaudited. No imported audit set covers this version. |
| `keccak` | 0.2.2 | Keccak permutation of shake | Unaudited. No imported audit set covers this version. |
| `libc` | 0.2.191 | the `O_NONBLOCK` constant that `glemo-verify` passes to `open` on Unix, and hardware feature detection of cpufeatures, linked on aarch64 targets only | Unaudited. No imported audit set covers this version. Not a dependency of `glemo-formats` or `glemo-verify-core` on x86_64, `wasm32-unknown-unknown` or `thumbv7em-none-eabi`. |
| `miniz_oxide` | 0.9.1 | inflate of the zlib stream of a status list token, with the output capped at 1 MiB; only the `with-alloc` feature is enabled | Unaudited. No imported audit set covers this version. |
| `ml-dsa` | 0.1.2 | ML-DSA-65 signature verification | Unaudited. No imported audit set covers this version. |
| `module-lattice` | 0.2.4 | lattice arithmetic of ml-dsa | Unaudited. No imported audit set covers this version. |
| `p256` | 0.14.0 | P-256 arithmetic of ES256 | Unaudited. No imported audit set covers this version. |
| `pkcs8` | 0.11.0 | none: named only by a weak feature of ml-dsa | Unaudited. Not compiled into the verifier; cargo-vet resolves it with spki. |
| `primefield` | 0.14.0 | field arithmetic of p256 | Unaudited. No imported audit set covers this version. |
| `primeorder` | 0.14.0 | curve arithmetic of p256 | Unaudited. No imported audit set covers this version. |
| `proc-macro2` | 1.0.107 | none at run time: procedural macro dependency of clap_derive, and of the optional zeroize feature that a test dependency enables | Unaudited. No imported audit set covers this version. Not linked into the binary; it runs at build time. |
| `rfc6979` | 0.6.0 | deterministic nonces of ecdsa signing, a dependency of the `ecdsa` feature of p256; the verifier does not sign | Unaudited. No imported audit set covers this version. |
| `sec1` | 0.8.1 | SEC1 point decoding of p256 | Unaudited. No imported audit set covers this version. |
| `sha2` | 0.11.0 | SHA-256 of ES256 and of key thumbprints | Unaudited. No imported audit set covers this version. |
| `shake` | 0.1.0 | SHAKE256 of ml-dsa | Unaudited. No imported audit set covers this version. |
| `signature` | 3.0.0 | verifier traits of ecdsa and ml-dsa | Unaudited. No imported audit set covers this version. |
| `spki` | 0.8.1 | none: named only through pkcs8 | Unaudited. Not compiled into the verifier; cargo-vet resolves it with pkcs8. |
| `sponge-cursor` | 0.1.0 | buffering of shake | Unaudited. No imported audit set covers this version. |
| `syn` | 2.0.119 | none: procedural macro dependency of an optional zeroize feature | Unaudited. Not compiled into the verifier; cargo-vet resolves it with zeroize_derive. |
| `syn` | 3.0.10 | none at run time: procedural macro dependency of clap_derive | Unaudited. No imported audit set covers this version. Not linked into the binary; it runs at build time. |
| `typenum` | 1.20.1 | type-level integers of hybrid-array | Unaudited. No imported audit set covers this version. |
| `unicode-ident` | 1.0.27 | none at run time: procedural macro dependency of clap_derive, through proc-macro2 and syn | Unaudited. No imported audit set covers this version. Not linked into the binary; it runs at build time. |
| `wnaf` | 0.14.1 | scalar multiplication support of primeorder | Unaudited. No imported audit set covers this version. |
| `zeroize` | 1.9.2 | memory clearing traits of the RustCrypto crates; its `derive` feature is not enabled | Unaudited. No imported audit set covers this version. |
| `zeroize_derive` | 1.5.0 | none: the optional `derive` feature of zeroize | Unaudited. Not compiled into the verifier; cargo-vet resolves it with proc-macro2, syn and unicode-ident. |

The other third-party crates in the lockfile are either built for tests only and never linked into the verifier, so their criterion is `safe-to-run`, or covered by imported audit sets. As of 2026-11-28 twenty-two crate versions are covered by imported audit sets (block-buffer 0.10.4, cpufeatures 0.2.17 and 0.3.1, digest 0.10.7, fiat-crypto, generic-array, getrandom, heck, keccak 0.1.6, num-traits, ppv-lite86, quote, r-efi, rand_chacha, rand_core 0.6.4, 0.9.5 and 0.10.1, rand_xorshift, subtle, unarray, wasip2 and wit-bindgen), and 22 carry a noted `safe-to-run` exemption: bitflags, crypto-common 0.1.7, fips204, itoa, memchr, p384, proptest, rand, regex-syntax, ryu-js, serde, serde-transcode, serde_core, serde_derive, serde_jcs, serde_json, serde_json_canonicalizer, sha3, version_check, zerocopy, zerocopy-derive and zmij. `p384` belongs to the vector generator `glemo-vectors`, which signs the ES384 vector R-008, is never published and is never linked into the verifier; a `cargo-vet` policy holds all of that crate's dependencies to `safe-to-run`. Two more exemptions cover versions that are not in the lockfile: they are the bases of imported delta audits that cover the r-efi 5.3.0 (zcash, from 5.2.0) and the digest 0.10.7 (bytecode-alliance, mozilla and isrg, from 0.9.0) in use.
