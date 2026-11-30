# glemo-open

Open-source verifier for Glemo decision receipts.

A decision receipt is a signed record of a decision taken under a policy, from verified evidence. This repository holds the code that is meant to check one, offline and deterministically, so that a counterparty can verify a receipt without trusting Glemo's servers.

> **Status: unreleased work in progress.** The verifier implements verification steps 1 to 9, 15 and 16 of the receipt profile. Steps 10 to 14 (status lists, transparency log inclusion, session attestations, policy re-execution and nullifiers) and the mandate profile are not implemented yet: supplying their inputs gives an `indeterminate` result, never `valid`. Not verified yet either: named presentations (the check of which disclosures a verifier asked for, `E_DISCLOSURE_EXCESS`), the key binding of a mandate, and a holder key other than a P-256 key signing with ES256. The profile text, which the vectors cite by section number, is not yet published.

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

## Verifying a presentation

A receipt that carries `cnf` is bound to a holder key. Its holder presents it to a third party together with a Key Binding JWT (RFC 9901 section 4.3), a short token signed with that key. Step 9 checks that the signature is the holder's, that the token names the audience and the nonce that you chose, that it was issued within `--skew` seconds of the clock, and that its `sd_hash` is the digest of the first signature and of the disclosures that were presented. It proves that whoever presented the receipt held the key at that moment, for this verifier and this occasion, so a presentation made for another verifier or another nonce cannot be replayed to you. It says nothing about who the holder is, and a nonce that you did not choose gives no protection against replay.

Give the audience and the nonce with `--aud` and `--nonce`; each needs the other, and giving only one is a usage error (exit 64). The token is read from `signatures[0].header.kb_jwt`, or from a file with `--kb-jwt <file>`, which needs both flags; whitespace around the token in the file is ignored, and when the receipt carries one and a file is given too, they must be the same text. A receipt with `cnf` and no token is `E_KB_REQUIRED`, unless you pass `--i-am-audience`, and a token that is given is verified even then. A token that cannot be verified is `E_KB_JWT`, never ignored: a malformed token, a signature by another key, another audience or nonce, an `iat`, `exp` or `nbf` outside the skew, an `sd_hash` of another presentation, a receipt without `cnf`, neither `--aud` nor `--nonce`, and a `kb_jwt` member anywhere but the unprotected header of the first signature: at the top level of the receipt, directly in a signature entry (beside `protected` and `signature`) or in the header of a signature other than the first, whatever its type. The one place where a `kb_jwt` member is ignored is a protected header, because RFC 9901 section 8.1 defines it only as an unprotected parameter and the issuer signs that text. The holder key is `cnf.jwk`, or the `jwk` in the header of the token when `cnf.jkt` is its RFC 7638 thumbprint; it must be a public P-256 key, and the token is signed with ES256. The token's payload is read as strictly as the receipt, so a fractional `iat` is refused.

```sh
cargo run -p glemo-verify -- receipt vectors/TV-P/P-007/input/receipt.json \
  --trust vectors/TV-P/P-007/input/trust.json \
  --trust-pin "$(cat vectors/TV-P/P-007/input/pin)" --now 1793534520 \
  --aud https://audit.regulator.example --nonce n-6f1c9b2e4d8a7f30c5a91e0b3d7f4a62 --format text
echo $?  # 0
cargo run -p glemo-verify -- receipt vectors/TV-P/P-007/input/receipt.json \
  --trust vectors/TV-P/P-007/input/trust.json \
  --trust-pin "$(cat vectors/TV-P/P-007/input/pin)" --now 1793534520 \
  --aud https://audit.regulator.example --nonce n-another --format text
echo $?  # 1
```

The first prints `pass key_binding` among its checks and `result: valid`. The second is the same presentation for a verifier that asked for another nonce: it prints `fail key_binding E_KB_JWT` and `result: invalid`. A test runs these commands as written. The vectors `vectors/TV-P` show the other cases, from P-008 (another nonce) to P-012 (the audience of the receipt).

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
glemo-verify receipt receipt.json --trust bundle.json --trust-pin <sha256> --aud <audience> --nonce <nonce> [--kb-jwt token.txt]
glemo-verify jcs payload.json
glemo-verify trust show bundle.json [--trust-pin <sha256>]
glemo-verify trust update candidate.json --against current.json --trust-pin <sha256 of current>
glemo-verify vectors run [--filter 'TV-R-*']
```

Exit codes: 0 valid, 1 invalid, 2 indeterminate, 3 input error (a file cannot be read, is larger than 16 MiB or is not well-formed JSON: a receipt or a bundle that is not JSON is a 3, JSON that breaks the receipt rules is an invalid receipt, 1, and JSON that is not accepted as a bundle is a trust error, 4), 4 trust error (the bundle is not pinned, not accepted or expired), 64 usage error. `--i-am-audience` says that the verifier is the audience of the receipt, which excuses a missing key binding JWT but not one that is wrong. `--quiet` prints no report. `--warnings-as-errors` exits 1 instead of 0 when a valid result carries a warning; in this version every valid result carries `W_STATUS_UNKNOWN` and `W_INCLUSION_UNKNOWN`, because status lists and log inclusion are not verified yet, so with the flag a valid receipt exits 1. `--format json` prints the report of the verification core unchanged; `--format text` prints one line per check and the result. `--disclosures` and `--kb-jwt` (with `--aud` and `--nonce`) are verified, steps 8 and 9. `--disclosures` takes a JSON array of strings or a receipt, whose `signatures[0].header.disclosures` it reads; a receipt is parsed as the verifier parses one, so a file that steps 1 or 2 of the verification refuse is an input error (exit 3) whose message names the code that the same object would get as a receipt: `E_PARSE` for a file that mixes the general and flattened syntaxes, has `disclosures` anywhere but the first header or is any other object that is not a receipt, and `E_TYP`, `E_HEADER_FORBIDDEN`, `E_CRIT_UNSUPPORTED` or `E_SIZE` for the errors of a protected or unprotected header or of the size. Inputs that a later version verifies (`--status-list`, `--checkpoint`, `--inclusion`, `--attestation`, `--policy`, `--nullifier-proof`) are passed to the core, which reports them as `unsupported` and the result as `indeterminate`. `vectors run` checks the corpus against its `MANIFEST.json` (a listed vector that is missing or one that is not listed fails) and every vector against its frozen output, and exits 1 if any differs; `--corpus <dir>` runs the vectors of another directory with the same layout.

## Assurance

What is tested, and how:

- **Vectors.** The conformance corpus in `vectors/` has 81 conformance vectors: canonicalization TV-C (5), trust bundles TV-K (7), receipts TV-R (45), presentations TV-P (13, which show the disclosures of step 8 and the key binding of step 9), status lists TV-S (10, which show what step 10 reads from the status list token of a receipt) and one fixture. It is generated with real signatures from public seeds, checked byte for byte against the emitter, and run by the test suites and by `glemo-verify vectors run`. Each negative vector fails exactly the check it names.
- **Differential tests.** The in-house JSON parser and the RFC 8785 canonicalization are compared with independent implementations (`serde_json`, `serde_jcs`, `serde_json_canonicalizer`), ML-DSA-65 with `fips204`, and the Ed25519 point check with 1,232 strings classified by an independent Python implementation. Signatures are also checked against RFC 7515, RFC 9964, NIST ACVP and Wycheproof vectors.
- **Fuzzing.** `fuzz/` has seven `cargo-fuzz` targets: the receipt envelope parser, strict JSON with canonicalization, trust bundle parsing and chain verification, the disclosure processing of step 8, the Key Binding JWT parser, the status list token parser, and the whole `verify_receipt` entry point with a fixed trust bundle, under four sets of options, one of which has the audience and the nonce of the TV-P vectors so that the whole of step 9 is reachable. They check properties as well as the absence of panics (the canonical form parses back to the same value, a wrong pin never anchors a bundle, a report is `valid` only if no check failed). `fuzz/seed.sh` seeds them so that they start from valid receipts and presentations: the receipts of TV-R, TV-P and the fixtures for `envelope`, `verify_receipt` and `json_jcs` (which also gets their payloads and the TV-C payloads) and `disclosures` (the payload and the disclosure texts of each), the trust bundles of TV-K and TV-R and their payloads for `trust_bundle`, and for `kb_jwt` the Key Binding JWTs that the TV-P receipts carry, two Key Binding JWTs of RFC 9901 (section 5.2 and Appendix A) and two structured seeds of the parser, and for `status_list` compact and General tokens that `fuzz/seed.sh` builds around the lists of draft-ietf-oauth-status-list-21 (the 12-entry list of section 4.1 and the 2-bit list of Appendix C.2) and two that the parser refuses. It creates the working corpus `fuzz/corpus/<target>` where libFuzzer keeps the inputs it finds, without emptying one that an earlier run left, and it deletes only in a seed directory that it created. All six targets ran for 10 minutes each on the code of this version, from those seeds, without a crash: 14,567,280 executions in all (`envelope` 2,446,223, `json_jcs` 2,728,903, `trust_bundle` 191,447, `disclosures` 726,423, `verify_receipt` 149,956 and `kb_jwt` 8,324,328). `status_list`, added after that run, ran for 60 seconds from its seeds without a crash: 30,146 executions; the 10-minute run is not repeated for it. The target checks that an entry is readable exactly below `entries()`, that the fields of a parsed token meet the rules, and that tokens built around any list of 1 to 65,535 bytes parse back to it; `miniz_oxide` skips the Adler-32 comparison in a build with `--cfg fuzzing`, which `cargo-fuzz` sets, so the tests, not this target, cover the checksum. CI runs each for one minute on every pull request and for 45 minutes every week (`.github/workflows/fuzz.yml`). Run one with `fuzz/seed.sh && cargo +nightly-2026-11-28 fuzz run envelope fuzz/corpus/envelope fuzz/seeds/envelope`. The digest of a disclosure is a SHA-256, so the fuzzer reaches the rules that apply after a digest matches only by building the digest into the payload, which the `disclosures` target does for the top level and the first array; the rest of step 8 is covered by the vectors and the tests.
- **Bounded proofs.** `cargo kani` (Kani 0.68, CBMC 6.11) proves 21 harnesses, each for every input of the size it names and within the unwind bound on the harness. Times are for four harnesses at a time on a 16-core x86-64 machine; the 20 earlier harnesses, with the build, took 9 minutes 45 seconds on the code before the status list token, and the one added for it took 1.3 seconds of verification (5.6 seconds with the build) on its own.

  | Harness file | Property | Bound | Time |
  | --- | --- | --- | --- |
  | `crates/glemo-formats/src/kani.rs` | every group of 4 characters is rejected or decodes to 3 bytes that encode back to it | 4 bytes, unwind 6 | 102 s |
  | | every tail of 3 characters is rejected or decodes to 2 bytes that encode back to it | 3 bytes, unwind 6 | 44 s |
  | | every 3 bytes encode to 4 characters that decode back to them | 3 bytes, unwind 6 | 50 s |
  | | every 2 bytes encode to 3 characters that decode back to them | 2 bytes, unwind 6 | 30 s |
  | | the Key Binding JWT parser never panics on a text whose characters are each `.` or `A`: only its size, parts and empty-part checks are reached | 3 characters, unwind 4 | 54 s |
  | | a Key Binding JWT time claim is read from every integer of the profile's range and is rejected exactly when it is negative | any integer, unwind 2 | 1 s |
  | | `status_list::read_entry` over a list of two bytes returns, for every width of 0 to 255 bits and every 64-bit index, the entry that the bit definition of the draft gives, and `None` exactly when the width is not 1, 2, 4 or 8 or the entry is outside the list | 2 bytes, any width and index, unwind 10 | 1.3 s |
  | `crates/glemo-verify-core/src/sig/es256/kani.rs` | a 64-byte `r \|\| s` is accepted exactly when both scalars are in `[1, n - 1]` and `s` is at most `n / 2`, with `Invalid` or `HighS` otherwise | 64 bytes, unwind 70 | 165 s |
  | | a signature of any other length up to 65 bytes is `Invalid` | 0 to 65 bytes, unwind 70 | 17 s |
  | `crates/glemo-verify-core/src/sig/ed25519/kani.rs` | the field operations `add`, `sub`, `mul`, `fold` and `sub_raw` never panic, `sub_raw` does not grow its first operand | any limbs, unwind 6 | 1 to 33 s each |
  | | `canonical` leaves a value below `2^255 - 19` | any 256 bits, unwind 6 | 1 s |
  | | an encoding whose `y` is at or above `2^255 - 19` is refused | 32 bytes, unwind 34 | 136 s |
  | | the encodings of the points of order 1, 2, 4 and 8 are refused, with either sign bit (five harnesses) | 1 sign bit, unwind 34 | 128 to 161 s each |

  The base64url proofs cover the group and the tail that make up the 43 characters of a `kid`, through the fixed-size interface of `base64ct` that `base64url` wraps; a proof over the whole 43-character text did not finish in ten minutes, so that the groups are joined correctly is left to the tests, the differential tests and the fuzz targets. The Ed25519 square root, a 256-step exponentiation, is not proved. A bounded proof says nothing about inputs of another length: **these are a complement to the fuzz targets, not a proof that the parsers never panic on input of arbitrary length.** CI runs them in the `kani` job with a 30-minute limit, outside the required gate because the job takes longer than the others, with the two commands that `CONTRIBUTING.md` documents: `cargo kani -p glemo-formats -j 4 --output-format=terse`, and the same for `glemo-verify-core` with `RUSTFLAGS="--cfg miri"`, because Kani cannot model the inline assembly with which `cpufeatures` reads CPUID otherwise. A test fails when the job and `CONTRIBUTING.md` name different commands.
- **Mutation testing.** `cargo mutants` over `glemo-formats` and `glemo-verify-core` (`.cargo/mutants.toml`) changes the code one operator at a time and requires a test to fail. A mutant that survives in the signature backends, receipt verification, disclosures, trust bundles or claims validation has a test that fails on it, or is named in `mutants-equivalent.md` with the reason no test can kill it and left out of the run by a pattern in `.cargo/mutants.toml` that matches that mutant alone; a test fails when the two files do not name the same mutants. CI runs it weekly in eight shards (`.github/workflows/mutants.yml`), so a shard fails on a new survivor, not on a known one. The last full run, over both crates and made before step 9 (the key binding), tested 1374 mutants: 843 in `glemo-formats` (659 caught, 5 missed, 10 timeouts, 169 unviable) and 531 in `glemo-verify-core` (396 caught, 1 missed, 13 timeouts, 121 unviable). A second run over what the first did not catch and the files changed since, with a 900-second timeout, tested 251 mutants: 15 in `glemo-formats` (1 caught, 7 missed, 7 timeouts) and 236 in `glemo-verify-core` (177 caught, 2 missed, 3 timeouts, 54 unviable). Of its 19 survivors, 2 were killed afterwards by new tests, each kill confirmed by `cargo mutants` on that mutant; 7 are listed in `mutants-equivalent.md` as equivalent and 10 as non-terminating, each with its reason. On the code of step 9, a run over the files that it touches in `glemo-formats` and `glemo-verify-core`, under the same configuration, tested 391 mutants: 299 caught, 0 missed, 0 timeouts, 92 unviable. Not every mutant is caught by an assertion: the equivalent ones cannot be, and the non-terminating ones are stopped only by the timeout.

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
