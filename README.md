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

## Using the command line verifier

`glemo-verify` is offline: it opens no network connection and has no code that could, and `--online` is rejected. A trust bundle is accepted only against a pin, the unpadded base64url SHA-256 of its payload, that comes from a source you already trust; a release will embed a pinned bundle once production keys exist.

```sh
glemo-verify receipt receipt.json --trust bundle.json --trust-pin <sha256> [--now <unix>] [--format json|text]
glemo-verify jcs payload.json
glemo-verify trust show bundle.json [--trust-pin <sha256>]
glemo-verify trust update candidate.json --against current.json --trust-pin <sha256 of current>
glemo-verify vectors run [--filter 'TV-R-*']
```

Exit codes: 0 valid, 1 invalid, 2 indeterminate, 3 input error (a file cannot be read, is larger than 16 MiB or is not well-formed JSON: a receipt or a bundle that is not JSON is a 3, JSON that breaks the receipt rules is an invalid receipt, 1, and JSON that is not accepted as a bundle is a trust error, 4), 4 trust error (the bundle is not pinned, not accepted or expired), 64 usage error. `--i-am-audience` says that the verifier is the audience of the receipt. `--quiet` prints no report. `--warnings-as-errors` exits 1 instead of 0 when a valid result carries a warning. `--format json` prints the report of the verification core unchanged; `--format text` prints one line per check and the result. Inputs that a later version verifies (`--status-list`, `--checkpoint`, `--inclusion`, `--attestation`, `--policy`, `--nullifier-proof`, `--kb-jwt`) are passed to the core, which reports them as `unsupported` and the result as `indeterminate`. `vectors run` checks the corpus against its `MANIFEST.json` (a listed vector that is missing or one that is not listed fails) and every vector against its frozen output, and exits 1 if any differs; `--corpus <dir>` runs the vectors of another directory with the same layout.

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
