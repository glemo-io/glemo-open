//! Reference emitter of the Glemo conformance vectors.
//!
//! [`corpus`] builds every vector of `vectors/` in memory and [`Corpus::write`] puts them on disk. Every signature is
//! made for real with keys derived from public seeds, ES256 with RFC 6979 and ML-DSA-65 in its deterministic variant, so
//! two runs give the same bytes. The emitter is a test tool: it signs, which the verifier never does, and it never ships
//! with the verifier.

#![allow(
    clippy::integer_division_remainder_used,
    clippy::std_instead_of_alloc,
    clippy::std_instead_of_core
)]

mod bundle;
mod corpus;
mod fixtures;
mod keys;
mod manifest;
mod receipt;
mod tv_c;
mod tv_k;
mod tv_r;

pub use corpus::{Corpus, Hook, OWNED, Phase, WriteOptions, dir_tree_hash, read_owned};

const README: &str = "# Glemo conformance vectors\n\nTest vectors for the Glemo Receipt Profile and its verifier, in the layout of section 6.6 of the profile. Any implementation can run them.\n\n- `MANIFEST.json` lists every vector with the result, the first fatal code, the warnings and the exit code that the profile requires. The expectations are written from the profile text and not copied from the output of a verifier. A vector that another slice of the verifier owns is listed as deferred.\n- `TV-C` holds the canonicalization vectors C-001 to C-005, `TV-K` the trust bundle vectors K-001 to K-007 and `TV-R` the receipt vectors R-001 to R-047 except R-030 and R-035.\n- Each vector is a directory with `input/`, a `README.md` that says what is being tested and the expected outputs in `expected/`: the canonical bytes or the error of a TV-C vector, the exit code and the other expected files of a TV-K vector, and the exit code of a TV-R vector. `expected/report.json` of a TV-R vector arrives with the verifier report, and the report is checked against the manifest.\n- `keys` publishes every test key by label, seed and public JWK. The keys are public and never production keys.\n- `fixtures` holds receipts that are not vectors of the profile's list but that the tests use, such as the authorization receipt with its mandate that R-020 leaves out.\n\nSignatures are real: ES256 follows RFC 6979 with a low `s` and ML-DSA-65 is deterministic, so regenerating gives the same bytes. `cargo run -p glemo-vectors -- generate --out vectors` rewrites everything except this licence file, and a test fails if what is committed differs from what it writes.\n\nThe emitter builds the corpus in a private staging directory inside the output directory and moves it into place by rename, so a link planted in the output directory is never written through, and it refuses an output directory that is itself a symbolic link unless `--resolve-out-link` is passed. Only the last component of the path is checked: on macOS `/tmp` is a link to `/private/tmp`, so `--out /tmp/vectors` works as it is and `--out /tmp` needs the flag. `glemo-vectors --help` says the same.\n\nLicence: CC0-1.0, see `LICENSE`.\n";

/// Every file of the corpus, which is what `generate --out vectors` writes.
#[must_use]
pub fn corpus() -> Corpus {
    keys::reset_used();
    let mut corpus = Corpus::default();
    corpus.insert("README.md", README);
    let mut entries = Vec::new();
    tv_c::add(&mut corpus, &mut entries);
    tv_k::add(&mut corpus, &mut entries);
    tv_r::add(&mut corpus, &mut entries);
    corpus.insert("MANIFEST.json", manifest::render(entries));
    keys::publish(&mut corpus);
    corpus
}
