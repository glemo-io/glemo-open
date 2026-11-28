//! The emitter writes the same bytes every time, from published seeds, and the manifest lists every vector directory.

#![allow(
    clippy::integer_division_remainder_used,
    clippy::std_instead_of_alloc,
    clippy::std_instead_of_core
)]

use glemo_vectors::{Corpus, OWNED, Phase, WriteOptions, corpus, dir_tree_hash, read_owned};
use ml_dsa::{Keypair, MlDsa65, SigningKey as MlDsaSigningKey};
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::collections::BTreeSet;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::LazyLock;

fn generated() -> &'static Corpus {
    static CORPUS: LazyLock<Corpus> = LazyLock::new(corpus);
    &CORPUS
}

fn scratch(name: &str) -> PathBuf {
    let dir = PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join(name);
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).expect("a scratch directory");
    dir
}

fn run_binary(out: &Path) {
    let status = Command::new(env!("CARGO_BIN_EXE_glemo-vectors"))
        .args(["generate", "--out"])
        .arg(out)
        .status()
        .expect("the emitter runs");
    assert!(status.success(), "the emitter exits with 0");
}

fn b64(bytes: &[u8]) -> String {
    use base64ct::{Base64UrlUnpadded, Encoding};
    Base64UrlUnpadded::encode_string(bytes)
}

fn hex_decode(text: &str) -> Vec<u8> {
    (0..text.len())
        .step_by(2)
        .map(|index| u8::from_str_radix(&text[index..index + 2], 16).expect("hexadecimal"))
        .collect()
}

fn manifest() -> Value {
    serde_json::from_slice(&generated().files()["MANIFEST.json"]).expect("the manifest is JSON")
}

#[test]
fn generation_is_byte_reproducible() {
    let (first, second) = (scratch("first-run"), scratch("second-run"));
    run_binary(&first);
    run_binary(&second);
    let hash = dir_tree_hash(&first).expect("the first tree");
    assert_eq!(hash, dir_tree_hash(&second).expect("the second tree"));
    assert_eq!(
        hash,
        generated().tree_hash(),
        "the binary writes the corpus"
    );
    assert_eq!(
        hash,
        corpus().tree_hash(),
        "two builds in one process agree"
    );

    run_binary(&first);
    assert_eq!(
        hash,
        dir_tree_hash(&first).expect("the rewritten tree"),
        "writing over an existing tree gives the same tree"
    );
}

#[test]
fn writing_replaces_what_the_emitter_owns_and_nothing_else() {
    let out = scratch("replaced");
    fs::create_dir_all(out.join("TV-R/R-999")).expect("a stale vector");
    fs::write(out.join("TV-R/R-999/README.md"), "stale").expect("a stale file");
    fs::write(out.join("MANIFEST.json"), "stale").expect("a stale manifest");
    fs::write(out.join("LICENSE"), "kept").expect("a licence");
    run_binary(&out);
    assert!(!out.join("TV-R/R-999").exists());
    assert_eq!(fs::read(out.join("LICENSE")).expect("the licence"), b"kept");
    assert_eq!(
        dir_tree_hash(&out).expect("the tree"),
        generated().tree_hash()
    );
    assert!(OWNED.contains(&"TV-R"));
}

#[test]
fn manifest_lists_every_vector_directory() {
    let out = scratch("listed");
    run_binary(&out);
    let manifest: Value =
        serde_json::from_slice(&fs::read(out.join("MANIFEST.json")).expect("a manifest"))
            .expect("JSON");
    let entries = manifest["vectors"].as_array().expect("an array");

    let mut listed = BTreeSet::new();
    let mut deferred = BTreeSet::new();
    for entry in entries {
        let id = entry["id"].as_str().expect("an id");
        let suite = entry["suite"].as_str().expect("a suite");
        assert!(
            listed.insert(format!("{suite}/{id}")),
            "{id} is listed twice"
        );
        assert!(
            entry["title"]
                .as_str()
                .is_some_and(|title| !title.is_empty())
        );
        if entry.get("deferred").is_some() {
            deferred.insert(format!("{suite}/{id}"));
            assert!(
                entry.get("path").is_none(),
                "{id} is deferred and has no directory"
            );
            assert!(
                entry["deferred"]["slice"].as_str().is_some(),
                "{id} names its slice"
            );
            assert!(!out.join(suite).join(id).exists(), "{id} is deferred");
            continue;
        }
        let path = entry["path"].as_str().expect("a path");
        assert_eq!(path, format!("{suite}/{id}"));
        let dir = out.join(path);
        assert!(dir.join("README.md").is_file(), "{id}: README.md");
        assert!(dir.join("input").is_dir(), "{id}: input/");
        let result = entry["result"].as_str().expect("a result");
        assert!(
            ["valid", "invalid", "indeterminate", "trust_error"].contains(&result),
            "{id}: {result}"
        );
        assert_eq!(entry["code"].is_null(), result == "valid", "{id}: the code");
        assert!(entry["warnings"].is_array(), "{id}: warnings");
        assert!(entry.get("exit_code").is_some(), "{id}: exit_code");
    }

    let mut on_disk = BTreeSet::new();
    for suite in ["TV-C", "TV-K", "TV-R"] {
        for entry in fs::read_dir(out.join(suite)).expect("a suite directory") {
            let entry = entry.expect("an entry");
            if entry.path().is_dir() {
                on_disk.insert(format!("{suite}/{}", entry.file_name().to_string_lossy()));
            }
        }
    }
    let emitted: BTreeSet<String> = listed.difference(&deferred).cloned().collect();
    assert_eq!(on_disk, emitted, "the directories and the manifest agree");

    let ids = |suite: &str| -> Vec<String> {
        listed
            .iter()
            .filter_map(|path| path.strip_prefix(&format!("{suite}/")).map(str::to_owned))
            .collect()
    };
    assert_eq!(ids("TV-C").len(), 5);
    assert_eq!(ids("TV-K").len(), 7);
    let receipts: Vec<String> = (1..=47).map(|n| format!("R-{n:03}")).collect();
    assert_eq!(ids("TV-R"), receipts, "R-001 to R-047, none missing");
    assert_eq!(
        deferred,
        BTreeSet::from(["TV-R/R-030".to_owned(), "TV-R/R-035".to_owned()])
    );
    assert_eq!(manifest["licence"], "CC0-1.0");
}

#[test]
fn every_valid_vector_lists_the_decision_it_is_asserted_by_and_every_invalid_one_a_code() {
    let manifest = manifest();
    for entry in manifest["vectors"].as_array().expect("an array") {
        if entry.get("deferred").is_some() || entry["suite"] != "TV-R" {
            continue;
        }
        let id = entry["id"].as_str().expect("an id");
        match entry["result"].as_str().expect("a result") {
            "valid" => {
                assert_eq!(entry["exit_code"], 0, "{id}");
                assert!(entry["asserted_by"]["decision"].is_string(), "{id}");
                assert!(entry["code"].is_null(), "{id}");
            }
            "invalid" => {
                assert_eq!(entry["exit_code"], 1, "{id}");
                let code = entry["code"].as_str().expect("a code");
                assert!(code.starts_with("E_"), "{id}: {code}");
            }
            other => panic!("{id}: {other}"),
        }
        for warning in entry["warnings"].as_array().expect("warnings") {
            assert!(warning.as_str().expect("a code").starts_with("W_"), "{id}");
        }
    }
}

fn thumbprint(canonical: &str) -> String {
    b64(&Sha256::digest(canonical.as_bytes()))
}

#[test]
fn test_keys_are_derived_from_published_seeds() {
    let seeds: Value = serde_json::from_slice(&generated().files()["keys/seeds.json"])
        .expect("the seeds are JSON");
    let keys = seeds["keys"].as_array().expect("an array");
    assert!(keys.len() >= 20, "{} keys", keys.len());
    let mut labels = BTreeSet::new();
    for key in keys {
        let label = key["label"].as_str().expect("a label");
        assert!(labels.insert(label), "{label} is listed twice");
        let seed = hex_decode(key["seed"].as_str().expect("a seed"));
        assert_eq!(
            seed,
            Sha256::digest(format!("glemo-test-seed/{label}").as_bytes()).to_vec(),
            "{label}: the seed is the hash of its label"
        );
        let seed: [u8; 32] = seed.try_into().expect("32 bytes");

        let (jwk, kid) = match key["alg"].as_str().expect("an alg") {
            "ES256" => {
                let secret = p256::ecdsa::SigningKey::from_slice(&seed).expect("a scalar");
                let point = secret.verifying_key().to_sec1_point(false);
                let (x, y) = (
                    b64(&point.as_bytes()[1..33]),
                    b64(&point.as_bytes()[33..65]),
                );
                let jwk = serde_json::json!({"kty": "EC", "alg": "ES256", "crv": "P-256", "x": x, "y": y});
                (
                    jwk,
                    thumbprint(&format!(
                        r#"{{"crv":"P-256","kty":"EC","x":"{x}","y":"{y}"}}"#
                    )),
                )
            }
            "ES384" => {
                let mut scalar = vec![0u8; 16];
                scalar.extend_from_slice(&seed);
                let secret = p384::ecdsa::SigningKey::from_slice(&scalar).expect("a scalar");
                let point = secret.verifying_key().to_sec1_point(false);
                let (x, y) = (
                    b64(&point.as_bytes()[1..49]),
                    b64(&point.as_bytes()[49..97]),
                );
                let jwk = serde_json::json!({"kty": "EC", "alg": "ES384", "crv": "P-384", "x": x, "y": y});
                (
                    jwk,
                    thumbprint(&format!(
                        r#"{{"crv":"P-384","kty":"EC","x":"{x}","y":"{y}"}}"#
                    )),
                )
            }
            "ML-DSA-65" => {
                let secret = MlDsaSigningKey::<MlDsa65>::from_seed(&seed.into());
                let public = b64(secret.verifying_key().encode().as_slice());
                let jwk = serde_json::json!({"kty": "AKP", "alg": "ML-DSA-65", "pub": public});
                (
                    jwk,
                    thumbprint(&format!(
                        r#"{{"alg":"ML-DSA-65","kty":"AKP","pub":"{public}"}}"#
                    )),
                )
            }
            other => panic!("{label}: {other}"),
        };
        assert_eq!(
            key["jwk"], jwk,
            "{label}: the public key follows from the seed"
        );
        assert_eq!(
            key["kid"].as_str(),
            Some(kid.as_str()),
            "{label}: the kid is the thumbprint"
        );
    }
    for label in [
        "root/a/es256",
        "root/a/ml-dsa-65",
        "issuer/es256",
        "issuer/ml-dsa-65",
        "decider/bank-a",
        "other/es384",
    ] {
        assert!(labels.contains(label), "{label} is published");
    }
}

#[test]
fn every_key_a_receipt_names_is_published() {
    let seeds: Value = serde_json::from_slice(&generated().files()["keys/seeds.json"])
        .expect("the seeds are JSON");
    let published: BTreeSet<&str> = seeds["keys"]
        .as_array()
        .expect("an array")
        .iter()
        .map(|key| key["kid"].as_str().expect("a kid"))
        .collect();
    for (path, bytes) in generated().files() {
        if !path.ends_with("/input/receipt.json") {
            continue;
        }
        let receipt: Value = serde_json::from_slice(bytes).expect("a receipt");
        for signature in receipt["signatures"].as_array().expect("signatures") {
            let protected = base64_decode(signature["protected"].as_str().expect("protected"));
            let header: Value = serde_json::from_slice(&protected).expect("a header");
            let kid = header["kid"].as_str().expect("a kid");
            assert!(published.contains(kid), "{path}: {kid}");
        }
    }
}

fn base64_decode(text: &str) -> Vec<u8> {
    use base64ct::{Base64UrlUnpadded, Encoding};
    Base64UrlUnpadded::decode_vec(text).expect("canonical base64url")
}

#[test]
fn the_committed_vectors_are_the_generated_ones() {
    let root = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../vectors");
    let on_disk = read_owned(&root).expect("the committed vectors");
    let expected = generated().files();
    for (path, bytes) in expected {
        let found = on_disk.get(path);
        assert!(found.is_some(), "{path} is not committed");
        assert!(
            found == Some(bytes),
            "{path} differs from the generated file"
        );
    }
    let extra: Vec<&String> = on_disk
        .keys()
        .filter(|path| !expected.contains_key(*path))
        .collect();
    assert!(
        extra.is_empty(),
        "files that the emitter does not generate: {extra:?}"
    );
}

#[test]
fn every_receipt_vector_has_the_exit_code_of_the_manifest() {
    let manifest = manifest();
    let mut checked = 0;
    for entry in manifest["vectors"].as_array().expect("an array") {
        if entry["suite"] != "TV-R" || entry.get("deferred").is_some() {
            continue;
        }
        let id = entry["id"].as_str().expect("an id");
        let path = format!("TV-R/{id}/expected/exit_code");
        let written = generated()
            .files()
            .get(&path)
            .unwrap_or_else(|| panic!("{path}"));
        assert_eq!(
            written.as_slice(),
            format!("{}\n", entry["exit_code"]).as_bytes(),
            "{id}"
        );
        assert!(
            !generated()
                .files()
                .contains_key(&format!("TV-R/{id}/expected/report.json")),
            "{id}: the report is frozen with the verifier"
        );
        checked += 1;
    }
    assert_eq!(checked, 45);
}

#[test]
fn the_authorization_receipt_fixture_is_emitted_outside_the_vector_ids() {
    for name in ["receipt.json", "trust.json", "pin", "options.json"] {
        let path = format!("fixtures/authorization-receipt-with-mandate/input/{name}");
        assert!(generated().files().contains_key(&path), "{path}");
    }
    assert!(
        generated()
            .files()
            .contains_key("fixtures/authorization-receipt-with-mandate/README.md")
    );
    assert!(OWNED.contains(&"fixtures"));
    let listed = manifest();
    assert!(
        listed["vectors"]
            .as_array()
            .expect("an array")
            .iter()
            .all(|entry| entry["id"] != "fixtures/authorization-receipt-with-mandate"),
        "a fixture is not a vector"
    );
}

#[cfg(unix)]
mod symlinks {
    use super::{dir_tree_hash, generated, scratch};
    use std::fs;
    use std::os::unix::fs::symlink;
    use std::path::Path;

    fn snapshot(dir: &Path) -> Vec<(String, Vec<u8>)> {
        let mut files = Vec::new();
        for entry in fs::read_dir(dir).expect("a directory") {
            let entry = entry.expect("an entry");
            files.push((
                entry.file_name().to_string_lossy().into_owned(),
                fs::read(entry.path()).unwrap_or_default(),
            ));
        }
        files.sort();
        files
    }

    fn write_over(out: &Path) {
        generated().write(out).expect("the corpus is written");
        assert_eq!(
            dir_tree_hash(out).expect("the tree"),
            generated().tree_hash(),
            "the tree under {out:?} is the corpus"
        );
        for owned in glemo_vectors::OWNED {
            let meta = fs::symlink_metadata(out.join(owned)).expect("an owned path");
            assert!(!meta.file_type().is_symlink(), "{owned} is not a link");
        }
    }

    #[test]
    fn a_dangling_symlink_is_replaced_and_its_target_is_never_created() {
        let base = scratch("dangling");
        let (out, elsewhere) = (base.join("out"), base.join("elsewhere"));
        fs::create_dir_all(&out).expect("out");
        fs::create_dir_all(&elsewhere).expect("elsewhere");
        for (name, target) in [
            ("README.md", "readme-target"),
            ("MANIFEST.json", "manifest-target"),
            ("TV-R", "vector-dir-target"),
        ] {
            symlink(elsewhere.join(target), out.join(name)).expect("a symlink");
        }
        write_over(&out);
        assert!(
            snapshot(&elsewhere).is_empty(),
            "nothing was written outside"
        );
    }

    #[test]
    fn a_live_symlink_is_replaced_and_its_target_is_left_alone() {
        let base = scratch("live");
        let (out, elsewhere) = (base.join("out"), base.join("elsewhere"));
        fs::create_dir_all(&out).expect("out");
        fs::create_dir_all(elsewhere.join("vectors/R-001")).expect("a directory");
        fs::write(elsewhere.join("readme.md"), "kept").expect("a file");
        fs::write(elsewhere.join("manifest.json"), "kept").expect("a file");
        fs::write(elsewhere.join("vectors/R-001/README.md"), "kept").expect("a file");
        symlink(elsewhere.join("readme.md"), out.join("README.md")).expect("a symlink");
        symlink(elsewhere.join("manifest.json"), out.join("MANIFEST.json")).expect("a symlink");
        symlink(elsewhere.join("vectors"), out.join("TV-R")).expect("a symlink");
        let before = (
            snapshot(&elsewhere),
            snapshot(&elsewhere.join("vectors")),
            snapshot(&elsewhere.join("vectors/R-001")),
        );
        write_over(&out);
        let after = (
            snapshot(&elsewhere),
            snapshot(&elsewhere.join("vectors")),
            snapshot(&elsewhere.join("vectors/R-001")),
        );
        assert_eq!(before, after, "the targets are untouched");
    }

    #[test]
    fn a_symlink_inside_an_owned_directory_is_removed_without_following_it() {
        let base = scratch("inside");
        let (out, elsewhere) = (base.join("out"), base.join("elsewhere"));
        fs::create_dir_all(out.join("TV-R")).expect("out");
        fs::create_dir_all(&elsewhere).expect("elsewhere");
        fs::write(elsewhere.join("keep.txt"), "kept").expect("a file");
        symlink(&elsewhere, out.join("TV-R/R-001")).expect("a symlink");
        write_over(&out);
        assert_eq!(
            snapshot(&elsewhere),
            vec![("keep.txt".to_owned(), b"kept".to_vec())]
        );
    }
}

#[cfg(unix)]
mod staging {
    use super::{
        Corpus, OWNED, Phase, WriteOptions, dir_tree_hash, generated, run_binary, scratch,
    };
    use std::fs;
    use std::io;
    use std::os::unix::fs::{PermissionsExt, symlink};
    use std::path::{Path, PathBuf};
    use std::process::Command;

    fn tree(dir: &Path) -> Vec<(String, Vec<u8>)> {
        fn visit(base: &Path, path: &Path, out: &mut Vec<(String, Vec<u8>)>) {
            let metadata = fs::symlink_metadata(path).expect("an entry");
            let relative = path
                .strip_prefix(base)
                .expect("under the base")
                .display()
                .to_string();
            if metadata.file_type().is_symlink() {
                out.push((format!("{relative} -> link"), Vec::new()));
            } else if metadata.is_dir() {
                out.push((format!("{relative}/"), Vec::new()));
                let mut entries: Vec<PathBuf> = fs::read_dir(path)
                    .expect("a directory")
                    .map(|entry| entry.expect("an entry").path())
                    .collect();
                entries.sort();
                for entry in entries {
                    visit(base, &entry, out);
                }
            } else {
                out.push((relative, fs::read(path).expect("a file")));
            }
        }
        let mut out = Vec::new();
        visit(dir, dir, &mut out);
        out
    }

    fn leftovers(out: &Path) -> Vec<String> {
        fs::read_dir(out)
            .expect("the output directory")
            .map(|entry| {
                entry
                    .expect("an entry")
                    .file_name()
                    .to_string_lossy()
                    .into_owned()
            })
            .filter(|name| name.starts_with(".glemo-vectors"))
            .collect()
    }

    fn write_hooked(
        corpus: &Corpus,
        out: &Path,
        resolve_output_link: bool,
        hook: &mut dyn FnMut(Phase<'_>, &Path),
    ) -> io::Result<()> {
        corpus.write_with(
            out,
            WriteOptions {
                resolve_output_link,
                hook: Some(hook),
            },
        )
    }

    #[test]
    fn a_link_planted_while_an_owned_entry_is_out_of_the_way_is_never_written_through() {
        for name in OWNED {
            let base = scratch(&format!("race-{name}"));
            let (out, elsewhere) = (base.join("out"), base.join("elsewhere"));
            fs::create_dir_all(&out).expect("out");
            fs::create_dir_all(elsewhere.join("inner")).expect("elsewhere");
            fs::write(elsewhere.join("inner/keep.txt"), "kept").expect("a file");
            fs::write(elsewhere.join("keep.txt"), "kept").expect("a file");
            generated().write(&out).expect("a first tree");
            fs::write(out.join("TV-R/old.txt"), "old").expect("a marker");
            fs::write(out.join("keys/old.txt"), "old").expect("a marker");
            let before = tree(&elsewhere);

            let target = if name.contains('.') {
                elsewhere.join("keep.txt")
            } else {
                elsewhere.clone()
            };
            let mut planted = false;
            let result = write_hooked(generated(), &out, false, &mut |phase, out| {
                if let Phase::OldMovedAside(moved) = phase {
                    if moved == name {
                        symlink(&target, out.join(name)).expect("the planter wins the race");
                        planted = true;
                    }
                }
            });
            assert!(planted, "{name}: the hook ran");
            assert_eq!(
                before,
                tree(&elsewhere),
                "{name}: nothing was written outside"
            );
            assert!(
                leftovers(&out).is_empty(),
                "{name}: the staging directory is gone"
            );
            match result {
                Ok(()) => {
                    assert_eq!(
                        dir_tree_hash(&out).expect("the tree"),
                        generated().tree_hash(),
                        "{name}: a write that succeeds is the whole corpus"
                    );
                    assert!(
                        !fs::symlink_metadata(out.join(name))
                            .expect("an entry")
                            .file_type()
                            .is_symlink(),
                        "{name}: the planted link was replaced"
                    );
                }
                Err(_) => {
                    assert_eq!(
                        fs::read(out.join("TV-R/old.txt")).expect("restored"),
                        b"old",
                        "{name}: a write that fails leaves the old tree"
                    );
                    assert_eq!(
                        fs::read(out.join("keys/old.txt")).expect("restored"),
                        b"old"
                    );
                }
            }
        }
    }

    #[test]
    fn a_link_planted_before_the_swap_is_replaced_not_followed() {
        for name in OWNED {
            let base = scratch(&format!("early-{name}"));
            let (out, elsewhere) = (base.join("out"), base.join("elsewhere"));
            fs::create_dir_all(&out).expect("out");
            fs::create_dir_all(&elsewhere).expect("elsewhere");
            fs::write(elsewhere.join("keep.txt"), "kept").expect("a file");
            let before = tree(&elsewhere);
            let mut planted = false;
            write_hooked(generated(), &out, false, &mut |phase, out| {
                if matches!(phase, Phase::Staged) {
                    symlink(&elsewhere, out.join(name)).expect("a link");
                    planted = true;
                }
            })
            .unwrap_or_else(|error| panic!("{name}: {error}"));
            assert!(planted);
            assert_eq!(before, tree(&elsewhere), "{name}");
            assert_eq!(
                dir_tree_hash(&out).expect("the tree"),
                generated().tree_hash(),
                "{name}"
            );
            assert!(leftovers(&out).is_empty());
        }
    }

    #[test]
    fn the_staging_directory_is_private_complete_and_apart_from_the_output_until_the_swap() {
        let base = scratch("staging-private");
        let out = base.join("out");
        fs::create_dir_all(&out).expect("out");
        fs::write(out.join("README.md"), "old readme").expect("an old file");
        let mut seen = false;
        write_hooked(generated(), &out, false, &mut |phase, out| {
            if matches!(phase, Phase::Staged) {
                let staging = leftovers(out);
                assert_eq!(staging.len(), 1, "{staging:?}");
                let staging = out.join(&staging[0]);
                let mode = fs::metadata(&staging)
                    .expect("staging")
                    .permissions()
                    .mode();
                assert_eq!(mode & 0o777, 0o700, "owner only");
                let staged = staging.join("new");
                for (path, bytes) in generated().files() {
                    assert_eq!(
                        &fs::read(staged.join(path)).expect("a staged file"),
                        bytes,
                        "{path}"
                    );
                }
                assert_eq!(
                    fs::read(out.join("README.md")).expect("untouched"),
                    b"old readme"
                );
                assert!(!out.join("MANIFEST.json").exists(), "nothing moved yet");
                seen = true;
            }
        })
        .expect("a write");
        assert!(seen);
        assert_eq!(
            dir_tree_hash(&out).expect("the tree"),
            generated().tree_hash()
        );
    }

    #[test]
    fn a_symlinked_output_directory_is_refused_unless_the_caller_resolves_it() {
        let base = scratch("out-link");
        let (real, link) = (base.join("real"), base.join("link"));
        fs::create_dir_all(&real).expect("real");
        fs::write(real.join("LICENSE"), "kept").expect("a file");
        fs::create_dir_all(real.join("TV-R")).expect("an old entry");
        fs::write(real.join("TV-R/old.txt"), "old").expect("a marker");
        symlink(&real, &link).expect("a link");

        let before = tree(&real);
        assert!(generated().write(&link).is_err(), "refused");
        assert_eq!(before, tree(&real), "nothing was removed or written");

        let resolved = WriteOptions {
            resolve_output_link: true,
            ..WriteOptions::default()
        };
        generated().write_with(&link, resolved).expect("resolved");
        assert_eq!(
            dir_tree_hash(&real).expect("the tree"),
            generated().tree_hash()
        );
        assert_eq!(fs::read(real.join("LICENSE")).expect("kept"), b"kept");
        assert!(
            fs::symlink_metadata(&link)
                .expect("the link")
                .file_type()
                .is_symlink()
        );
    }

    #[test]
    fn a_dangling_output_link_is_an_error_even_when_resolved_and_a_linked_ancestor_is_fine() {
        let base = scratch("out-dangling");
        let (gone, link) = (base.join("gone"), base.join("link"));
        symlink(&gone, &link).expect("a dangling link");
        let resolved = WriteOptions {
            resolve_output_link: true,
            ..WriteOptions::default()
        };
        assert!(generated().write_with(&link, resolved).is_err());
        assert!(!gone.exists(), "nothing was created behind the link");

        let (real, via) = (base.join("real"), base.join("via"));
        fs::create_dir_all(&real).expect("real");
        symlink(&real, &via).expect("a link");
        generated()
            .write(&via.join("vectors"))
            .expect("an ancestor may be a link");
        assert_eq!(
            dir_tree_hash(&real.join("vectors")).expect("the tree"),
            generated().tree_hash()
        );
    }

    #[test]
    fn the_command_refuses_a_linked_output_and_resolves_it_on_request() {
        let base = scratch("cli-link");
        let (real, link) = (base.join("real"), base.join("link"));
        fs::create_dir_all(&real).expect("real");
        symlink(&real, &link).expect("a link");
        let refused = Command::new(env!("CARGO_BIN_EXE_glemo-vectors"))
            .args(["generate", "--out"])
            .arg(&link)
            .output()
            .expect("the emitter runs");
        assert!(!refused.status.success());
        assert!(String::from_utf8_lossy(&refused.stderr).contains("--resolve-out-link"));
        assert!(tree(&real).len() == 1, "nothing was written");

        let status = Command::new(env!("CARGO_BIN_EXE_glemo-vectors"))
            .args(["generate", "--resolve-out-link", "--out"])
            .arg(&link)
            .status()
            .expect("the emitter runs");
        assert!(status.success());
        assert_eq!(
            dir_tree_hash(&real).expect("the tree"),
            generated().tree_hash()
        );

        let direct = scratch("cli-direct");
        run_binary(&direct);
        assert_eq!(
            dir_tree_hash(&direct).expect("the tree"),
            generated().tree_hash()
        );
    }

    #[test]
    fn help_documents_the_flag_and_the_macos_case() {
        let output = Command::new(env!("CARGO_BIN_EXE_glemo-vectors"))
            .arg("--help")
            .output()
            .expect("the emitter runs");
        assert!(output.status.success());
        let text = String::from_utf8_lossy(&output.stdout);
        assert!(text.contains("--resolve-out-link"), "{text}");
        assert!(text.contains("/tmp"), "{text}");
        assert!(text.contains("macOS"), "{text}");
    }
}
