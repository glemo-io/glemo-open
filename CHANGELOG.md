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
