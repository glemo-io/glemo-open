# Contributing

Thank you for helping. Read the [Code of Conduct](CODE_OF_CONDUCT.md) first. Changes to the receipt profile follow the process in [GOVERNANCE.md](GOVERNANCE.md).

## Developer Certificate of Origin

Every commit must carry a `Signed-off-by` line, added with `git commit -s`:

```
Signed-off-by: Your Name <you@example.com>
```

The line certifies the Developer Certificate of Origin 1.1:

```
Developer Certificate of Origin
Version 1.1

Copyright (C) 2004, 2006 The Linux Foundation and its contributors.

Everyone is permitted to copy and distribute verbatim copies of this
license document, but changing it is not allowed.


Developer's Certificate of Origin 1.1

By making a contribution to this project, I certify that:

(a) The contribution was created in whole or in part by me and I
    have the right to submit it under the open source license
    indicated in the file; or

(b) The contribution is based upon previous work that, to the best
    of my knowledge, is covered under an appropriate open source
    license and I have the right under that license to submit that
    work with modifications, whether created in whole or in part
    by me, under the same open source license (unless I am
    permitted to submit under a different license), as indicated
    in the file; or

(c) The contribution was provided directly to me by some other
    person who certified (a), (b) or (c) and I have not modified
    it.

(d) I understand and agree that this project and the contribution
    are public and that a record of the contribution (including all
    personal information I submit with it, including my sign-off) is
    maintained indefinitely and may be redistributed consistent with
    this project or the open source license(s) involved.
```

The CI `dco` job fails a pull request when a commit lacks a `Signed-off-by` line that matches its author's name and email, and maintainers do not merge such pull requests.

## Licence of contributions

Code is contributed under `Apache-2.0 OR MIT`. Profile text is contributed under CC-BY-4.0, and conformance vectors and schemas under CC0-1.0.

## Workflow

- Branch from `main` and keep each pull request to one change.
- Write code, comments, documentation and commit messages in English.
- Use [Conventional Commits](https://www.conventionalcommits.org/): `feat(formats): ...`, `fix(core): ...`, `chore: ...`.
- Write the test first, and watch it fail for the right reason.
- Keep comments minimal and follow the language's documentation standard: rustdoc on public items, no narrative comments.
- The core crates are `no_std`, contain no `unsafe`, perform no I/O and read no clock.

## Checks

CI runs these, and so should you before opening a pull request:

```sh
cargo fmt --all -- --check
cargo clippy --workspace --all-targets --all-features -- -D warnings
cargo test --workspace
cargo test --release --workspace
cargo build -p glemo-formats -p glemo-verify-core --no-default-features --target wasm32-unknown-unknown
cargo build -p glemo-formats -p glemo-verify-core --no-default-features --target thumbv7em-none-eabi
cargo deny check
cargo vet --locked
```

Fuzzing, bounded proofs and mutation testing need tools in your home directory, never `sudo`:

```sh
rustup toolchain install nightly-2026-11-28 --profile minimal --component rust-src llvm-tools
cargo install --locked --version 0.13.2 cargo-fuzz
fuzz/seed.sh
cargo +nightly-2026-11-28 fuzz run verify_receipt fuzz/corpus/verify_receipt fuzz/seeds/verify_receipt -- -max_total_time=60

cargo install --locked --version 0.68.0 kani-verifier && cargo kani setup
cargo kani -p glemo-formats -j 4 --output-format=terse
RUSTFLAGS="--cfg miri" cargo kani -p glemo-verify-core -j 4 --output-format=terse

cargo install --locked --version 27.1.0 cargo-mutants
cargo mutants --package glemo-formats --package glemo-verify-core --jobs 8 --output /var/tmp/mutants
```

A crash found by a fuzz target is fixed with a regression test and its reproducer committed. A mutant that survives in the signature backends, receipt verification, disclosures, trust bundles or claims validation needs a test that fails on it; one that cannot be killed is named in `mutants-equivalent.md` with the reason no test can kill it, and left out by a pattern in `exclude_re` of `.cargo/mutants.toml` that matches that name alone; `tools/glemo-vectors/tests/repository.rs` fails when the two files disagree. Large builds go to a disk, not to a RAM-backed `/tmp`: set `CARGO_TARGET_DIR` and `TMPDIR`.

The test `no_network_syscalls` of `glemo-verify` runs the binary in a network namespace that has no interface but loopback, with `unshare -n` or, without privileges, `unshare -Urn`. It fails if neither works, because then nothing shows that the binary needs no network. On Ubuntu 24.04 an AppArmor setting forbids unprivileged user namespaces; allow them with `sudo sysctl -w kernel.apparmor_restrict_unprivileged_userns=0`, which CI does before it runs the tests. A developer whose machine cannot create a namespace at all may set `GLEMO_ALLOW_MISSING_NETWORK_SANDBOX=1` to skip that one test; CI never sets it. Tests never run `sudo`.

New third-party dependencies need a justification in the pull request, a licence allowed by `deny.toml`, and a pass of `cargo vet --locked`. Cover the crate with an imported audit or with an audit you have actually performed. An exemption needs a note that states its basis: `safe-to-run` for a crate used only by tests, and `safe-to-deploy` for a production crate only if it is also listed in the dependency table of [SECURITY.md](SECURITY.md) by name and version, which CI checks. Do not add a publisher trust entry unless an imported set currently publishes an unexpired trust entry for that crate and publisher, and cite that set in the note.
