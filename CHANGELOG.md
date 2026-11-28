# Changelog

All notable changes to this project are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Added

- Cargo workspace with `glemo-formats`, `glemo-verify-core`, `glemo-verify` and `glemo-vectors`.
- Repository policies: governance, contribution rules with DCO, security policy and code of conduct.
- CI: formatting, clippy, tests on the minimum supported Rust version and on stable, `no_std` builds for `wasm32-unknown-unknown` and `thumbv7em-none-eabi`, DCO sign-off check, `cargo-deny`, `cargo-vet` and zizmor, all behind one required gate.
- `glemo-formats`: canonical unpadded base64url decoding, strict JSON parsing (unique keys, integers below 2^53 only) and RFC 8785 canonicalization, with conformance vectors C-001 to C-005.
- `glemo-formats`: `json::Integer` makes the safe integer range a type invariant, so every `Value` can be canonicalized.
- `glemo-formats`: the JSON parser is in-house, so the strictness rules no longer depend on which `serde_json` features a build enables; `base64ct` is the only production dependency.
- `glemo-formats`: JSON nesting is capped at 32 containers, far above the 6 levels a receipt uses, so a receipt nested deeper is rejected with `E_PARSE`. Parsing, canonicalization and serialization keep their open containers on the heap, and the cap bounds the recursion left in dropping a parsed value to a few kilobytes of stack.
- `glemo-formats`: `envelope::Envelope` parses the JWS JSON General Serialization of a receipt and applies steps 1 and 2 of verification, with the 256 KiB size limit checked before any parsing. Unprotected members (`disclosures`, `kb_jwt`, `receipts`) are read only from `signatures[0].header`, and every signature's unprotected header is checked: `x5c`, `jku` and `jwk` are `E_HEADER_FORBIDDEN`, `crit` is `E_CRIT_UNSUPPORTED`, and a name also present in the protected header is `E_PARSE`.
- `glemo-formats`: `header::ProtectedHeader` and `header::Alg` accept only the closed algorithm list (`ES256`, `ML-DSA-65`, `EdDSA`), the fixed `typ` and `cty`, and no `x5c`, `jku`, `jwk` or unsupported `crit` entry.
- `glemo-formats`: `Code` lists every error and warning code of the profile registry, and `FormatError::code` maps each rejection to its code.
- `glemo-formats`: `claims::Claims` reads a receipt payload into typed claims and validates it as step 3 of verification requires: the profile major version, the hash algorithms, the shape of every claim of a `decision` or `authorization` receipt, the critical claims, the closed enumerations, the reason codes, the `trust_level` of each attestation mode and the attestor set. Every violation is reported as a `Finding` with its registry code and a JSON Pointer, at most 32 per code. Unknown top-level claims and the private claims of `ext` are kept, a selector may not carry its value in the clear, and `_sd` is accepted only at the top level and in selectors. In a two-attestor set both attestors must run in a trusted execution environment, and `decision.mode` is allowed only in decision receipts. The signature policy and the decision signer are modelled but enforced by later steps.
