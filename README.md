# glemo-open

Open-source verifier for Glemo decision receipts.

A decision receipt is a signed record of a decision taken under a policy, from verified evidence. This repository holds the code that is meant to check one, offline and deterministically, so that a counterparty can verify a receipt without trusting Glemo's servers.

> **Status: unreleased work in progress.** The verifier implements verification steps 1 to 8, 15 and 16 of the receipt profile. Steps 9 to 14 (key binding, status lists, transparency log inclusion, session attestations, policy re-execution and nullifiers) and the mandate profile are not implemented yet: supplying their inputs gives an `indeterminate` result, never `valid`. The profile text, which the vectors cite by section number, is not yet published.

## Quick start

From the root of a fresh clone, with `rustup` installed. The first command runs every conformance vector against its frozen output. The second verifies the valid receipt R-001 with the trust bundle of the vector, anchored by the pin in the vector's `input/pin`, at the fixed time of its `input/options.json`. The third verifies R-005, whose ES256 signature does not verify.

```sh
cargo run -p glemo-verify -- vectors run
echo $?  # 0
cargo run -p glemo-verify -- receipt vectors/TV-R/R-001/input/receipt.json \
  --trust vectors/TV-R/R-001/input/trust.json \
  --trust-pin "$(cat vectors/TV-R/R-001/input/pin)" --now 1793534520 --format text
echo $?  # 0
cargo run -p glemo-verify -- receipt vectors/TV-R/R-005/input/receipt.json \
  --trust vectors/TV-R/R-005/input/trust.json \
  --trust-pin "$(cat vectors/TV-R/R-005/input/pin)" --now 1793534520 --format text
echo $?  # 1
```

The second prints `result: valid`, the third `fail signature.0 E_SIG_INVALID` and `result: invalid`. Keep `--now`: without it the verifier reads the system clock, and the vector receipts expire on 2026-12-01 at 12:00 UTC. A test runs these commands as written, so they stay current.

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

`glemo-verify` is offline: it opens no network connection and has no code that could, and `--online` is rejected. A trust bundle is accepted only against a pin, the unpadded base64url SHA-256 of its payload, that comes from a source you already trust; a release will embed a pinned bundle once production keys exist. Install it with `cargo install --locked --path crates/glemo-verify`, or write `cargo run -p glemo-verify --` in place of `glemo-verify`; the placeholders are your own files.

```sh
glemo-verify receipt receipt.json --trust bundle.json --trust-pin <sha256> [--now <unix>] [--format json|text]
glemo-verify jcs payload.json
glemo-verify trust show bundle.json [--trust-pin <sha256>]
glemo-verify trust update candidate.json --against current.json --trust-pin <sha256 of current>
glemo-verify vectors run [--filter 'TV-R-*']
```

Exit codes: 0 valid, 1 invalid, 2 indeterminate, 3 input error (a file cannot be read, is larger than 16 MiB or is not well-formed JSON: a receipt or a bundle that is not JSON is a 3, JSON that breaks the receipt rules is an invalid receipt, 1, and JSON that is not accepted as a bundle is a trust error, 4), 4 trust error (the bundle is not pinned, not accepted or expired), 64 usage error. `--i-am-audience` says that the verifier is the audience of the receipt. `--quiet` prints no report. `--warnings-as-errors` exits 1 instead of 0 when a valid result carries a warning; in this version every valid result carries `W_STATUS_UNKNOWN` and `W_INCLUSION_UNKNOWN`, because status lists and log inclusion are not verified yet, so with the flag a valid receipt exits 1. `--format json` prints the report of the verification core unchanged; `--format text` prints one line per check and the result. Inputs that a later version verifies (`--status-list`, `--checkpoint`, `--inclusion`, `--attestation`, `--policy`, `--nullifier-proof`, `--kb-jwt`) are passed to the core, which reports them as `unsupported` and the result as `indeterminate`. `vectors run` checks the corpus against its `MANIFEST.json` (a listed vector that is missing or one that is not listed fails) and every vector against its frozen output, and exits 1 if any differs; `--corpus <dir>` runs the vectors of another directory with the same layout.

## Assurance

What is tested, and how:

- **Vectors.** The conformance corpus in `vectors/` (canonicalization TV-C, trust bundles TV-K, receipts TV-R and fixtures) is generated with real signatures from public seeds, checked byte for byte against the emitter, and run by the test suites and by `glemo-verify vectors run`. Each negative vector fails exactly the check it names.
- **Differential tests.** The in-house JSON parser and the RFC 8785 canonicalization are compared with independent implementations (`serde_json`, `serde_jcs`, `serde_json_canonicalizer`), ML-DSA-65 with `fips204`, and the Ed25519 point check with 1,232 strings classified by an independent Python implementation. Signatures are also checked against RFC 7515, RFC 9964, NIST ACVP and Wycheproof vectors.
- **Fuzzing.** `fuzz/` has six `cargo-fuzz` targets: the receipt envelope parser, strict JSON with canonicalization, trust bundle parsing and chain verification, the disclosure processing of step 8, the Key Binding JWT parser, and the whole `verify_receipt` entry point with a fixed trust bundle. They check properties as well as the absence of panics (the canonical form parses back to the same value, a wrong pin never anchors a bundle, a report is `valid` only if no check failed). `fuzz/seed.sh` seeds them from `vectors/` and the examples of RFC 9901, so they start from valid receipts and presentations, and creates the working corpus `fuzz/corpus/<target>` where libFuzzer keeps the inputs it finds, without emptying one that an earlier run left. Each target but `kb_jwt` ran for 10 minutes on a 16-core machine from those seeds without a crash, and `kb_jwt` ran for one minute; CI runs each for one minute on every pull request and for 45 minutes every week (`.github/workflows/fuzz.yml`). Run one with `fuzz/seed.sh && cargo +nightly-2026-11-28 fuzz run envelope fuzz/corpus/envelope fuzz/seeds/envelope`. The digest of a disclosure is a SHA-256, so the fuzzer reaches the rules that apply after a digest matches only by building the digest into the payload, which the `disclosures` target does for the top level and the first array; the rest of step 8 is covered by the vectors and the tests.
- **Bounded proofs.** `cargo kani` (Kani 0.68, CBMC 6.11) proves 20 harnesses, each for every input of the size it names and within the unwind bound on the harness. Times are for four harnesses at a time on a 16-core x86-64 machine; the whole set takes about 7 minutes.

  | Harness file | Property | Bound | Time |
  | --- | --- | --- | --- |
  | `crates/glemo-formats/src/kani.rs` | every group of 4 characters is rejected or decodes to 3 bytes that encode back to it | 4 bytes, unwind 6 | 124 s |
  | | every tail of 3 characters is rejected or decodes to 2 bytes that encode back to it | 3 bytes, unwind 6 | 52 s |
  | | every 3 bytes encode to 4 characters that decode back to them | 3 bytes, unwind 6 | 59 s |
  | | every 2 bytes encode to 3 characters that decode back to them | 2 bytes, unwind 6 | 35 s |
  | | the Key Binding JWT parser never panics on a text whose characters are each `.` or `A`: only its size, parts and empty-part checks are reached | 3 characters, unwind 4 | 47 s |
  | | a Key Binding JWT time claim is read from every integer of the profile's range and is rejected exactly when it is negative | any integer, unwind 2 | 1 s |
  | `crates/glemo-verify-core/src/sig/es256/kani.rs` | a 64-byte `r \|\| s` is accepted exactly when both scalars are in `[1, n - 1]` and `s` is at most `n / 2`, with `Invalid` or `HighS` otherwise | 64 bytes, unwind 70 | 187 s |
  | | a signature of any other length up to 65 bytes is `Invalid` | 0 to 65 bytes, unwind 70 | 17 s |
  | `crates/glemo-verify-core/src/sig/ed25519/kani.rs` | the field operations `add`, `sub`, `mul`, `fold` and `sub_raw` never panic, `sub_raw` does not grow its first operand | any limbs, unwind 6 | 1 to 33 s each |
  | | `canonical` leaves a value below `2^255 - 19` | any 256 bits, unwind 6 | 1 s |
  | | an encoding whose `y` is at or above `2^255 - 19` is refused | 32 bytes, unwind 34 | 157 s |
  | | the encodings of the points of order 1, 2, 4 and 8 are refused, with either sign bit (five harnesses) | 1 sign bit, unwind 34 | 155 to 167 s each |

  The base64url proofs cover the group and the tail that make up the 43 characters of a `kid`, through the fixed-size interface of `base64ct` that `base64url` wraps; a proof over the whole 43-character text did not finish in ten minutes, so that the groups are joined correctly is left to the tests, the differential tests and the fuzz targets. The Ed25519 square root, a 256-step exponentiation, is not proved. A bounded proof says nothing about inputs of another length: **these are a complement to the fuzz targets, not a proof that the parsers never panic on input of arbitrary length.** CI runs them in the `kani` job with a 30-minute limit, outside the required gate because the job takes longer than the others, with the two commands that `CONTRIBUTING.md` documents: `cargo kani -p glemo-formats -j 4 --output-format=terse`, and the same for `glemo-verify-core` with `RUSTFLAGS="--cfg miri"`, because Kani cannot model the inline assembly with which `cpufeatures` reads CPUID otherwise. A test fails when the job and `CONTRIBUTING.md` name different commands.
- **Mutation testing.** `cargo mutants` over `glemo-formats` and `glemo-verify-core` (`.cargo/mutants.toml`) changes the code one operator at a time and requires a test to fail. A mutant that survives in the signature backends, receipt verification, disclosures, trust bundles or claims validation has a test that fails on it, or is named in `mutants-equivalent.md` with the reason no test can kill it and left out of the run by a pattern in `.cargo/mutants.toml` that matches that mutant alone; a test fails when the two files do not name the same mutants. CI runs it weekly in eight shards (`.github/workflows/mutants.yml`), so a shard fails on a new survivor, not on a known one. The last full run, over both crates, tested 1374 mutants: 843 in `glemo-formats` (659 caught, 5 missed, 10 timeouts, 169 unviable) and 531 in `glemo-verify-core` (396 caught, 1 missed, 13 timeouts, 121 unviable). A second run over what the first did not catch and the files changed since, with a 900-second timeout, tested 251 mutants: 15 in `glemo-formats` (1 caught, 7 missed, 7 timeouts) and 236 in `glemo-verify-core` (177 caught, 2 missed, 3 timeouts, 54 unviable). Of its 19 survivors, 2 were killed afterwards by new tests, each kill confirmed by `cargo mutants` on that mutant; 7 are listed in `mutants-equivalent.md` as equivalent and 10 as non-terminating, each with its reason. Not every mutant is caught by an assertion: the equivalent ones cannot be, and the non-terminating ones are stopped only by the timeout.

What is not done: **no external audit of the signature libraries (`p256`, `ecdsa`, `ml-dsa` and their dependencies) or of this code has taken place yet**; `SECURITY.md` lists the dependencies that no imported audit set covers. Fuzzing and mutation testing find defects, they do not show that there are none.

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
