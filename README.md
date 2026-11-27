# glemo-open

Open-source verifier for Glemo decision receipts.

A decision receipt is a signed record of a decision taken under a policy, from verified evidence. This repository holds the code that is meant to check one, offline and deterministically, so that a counterparty can verify a receipt without trusting Glemo's servers.

> Status: under construction. The workspace, repository policies and CI are in place; the verification logic lands crate by crate. Nothing here is released yet.

## Layout

| Path | Purpose |
| --- | --- |
| `crates/glemo-formats` | Strict parsing and canonical encodings of the receipt format. `no_std` + `alloc`. |
| `crates/glemo-verify-core` | Deterministic verification core. `no_std` + `alloc`, no I/O, no clock. |
| `crates/glemo-verify` | Command line verifier built on the core. |
| `tools/glemo-vectors` | Generator of the conformance test vectors. Not published. |

## Building

The toolchain is pinned in [`rust-toolchain.toml`](rust-toolchain.toml); `rustup` installs it on first use. The minimum supported Rust version is 1.87.

```sh
cargo build --workspace
cargo test --workspace
```

The core crates build for bare targets without the standard library:

```sh
rustup target add wasm32-unknown-unknown thumbv7em-none-eabi
cargo build -p glemo-formats -p glemo-verify-core --no-default-features --target wasm32-unknown-unknown
cargo build -p glemo-formats -p glemo-verify-core --no-default-features --target thumbv7em-none-eabi
```

## Project policies

- [CONTRIBUTING.md](CONTRIBUTING.md): how to contribute; every commit needs a DCO sign-off.
- [GOVERNANCE.md](GOVERNANCE.md): who maintains the project and how the profile changes.
- [SECURITY.md](SECURITY.md): how to report a vulnerability.
- [CODE_OF_CONDUCT.md](CODE_OF_CONDUCT.md): community standards.
- [CHANGELOG.md](CHANGELOG.md): notable changes.

## Licence

- Code: Apache-2.0 OR MIT, at your option. See [LICENSE-APACHE](LICENSE-APACHE) and [LICENSE-MIT](LICENSE-MIT).
- Profile text: CC-BY-4.0.
- Conformance vectors and schemas: CC0-1.0.

Each directory that holds profile text, vectors or schemas carries its own licence file.
