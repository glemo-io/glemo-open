//! The emitter writes the same bytes every time, from published seeds, only into a directory it creates, and the
//! manifest lists every vector directory.

#![allow(
    clippy::integer_division_remainder_used,
    clippy::std_instead_of_alloc,
    clippy::std_instead_of_core
)]

use glemo_vectors::{Corpus, Difference, OWNED, corpus, dir_tree_hash, read_owned};
use ml_dsa::{Keypair, MlDsa65, SigningKey as MlDsaSigningKey};
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::collections::BTreeSet;
use std::ffi::OsStr;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};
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

fn emitter<I: AsRef<OsStr>>(arguments: impl IntoIterator<Item = I>) -> Output {
    Command::new(env!("CARGO_BIN_EXE_glemo-vectors"))
        .args(arguments)
        .output()
        .expect("the emitter runs")
}

fn run_binary(out: &Path) {
    let output = emitter([OsStr::new("generate"), OsStr::new("--out"), out.as_os_str()]);
    assert!(
        output.status.success(),
        "the emitter exits with 0: {}",
        String::from_utf8_lossy(&output.stderr)
    );
}

fn check(dir: &Path) -> Output {
    emitter([
        OsStr::new("check"),
        OsStr::new("--against"),
        dir.as_os_str(),
    ])
}

fn generated_into(name: &str) -> PathBuf {
    let out = scratch(name).join("out");
    run_binary(&out);
    out
}

/// Every entry under `dir`, links recorded with their target and never followed.
fn tree(dir: &Path) -> Vec<(String, Vec<u8>)> {
    fn visit(base: &Path, path: &Path, out: &mut Vec<(String, Vec<u8>)>) {
        let metadata = fs::symlink_metadata(path).expect("an entry");
        let relative = path
            .strip_prefix(base)
            .expect("under the base")
            .display()
            .to_string();
        if metadata.file_type().is_symlink() {
            let target = fs::read_link(path).expect("a link");
            out.push((format!("{relative} -> {}", target.display()), Vec::new()));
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

/// Generation into `out`, which already exists in some form under `base`, fails through the library and the command,
/// names the path, and changes nothing under `base`.
fn assert_refused(base: &Path, out: &Path) {
    let before = tree(base);
    let error = generated()
        .write(out)
        .expect_err("the library refuses an existing path");
    assert!(
        error.to_string().contains(&out.display().to_string()),
        "the error names the path: {error}"
    );
    assert!(
        error
            .to_string()
            .contains("already exists; generate writes only into a directory it creates"),
        "the error says that the path exists and what to do: {error}"
    );
    assert_eq!(before, tree(base), "the library wrote nothing");

    let output = emitter([OsStr::new("generate"), OsStr::new("--out"), out.as_os_str()]);
    assert_eq!(output.status.code(), Some(2), "the command fails with 2");
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.contains(&out.display().to_string()),
        "the command names the path: {stderr}"
    );
    assert!(
        stderr.contains("already exists; generate writes only into a directory it creates"),
        "the command says why: {stderr}"
    );
    assert_eq!(before, tree(base), "the command wrote nothing");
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
    let base = scratch("reproducible");
    let (first, second) = (base.join("first"), base.join("second"));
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
}

/// The tree hash of the profile of the emitter, computed apart from it: for each file in path order, the length of the
/// path as eight bytes big endian, the path, the length of the content in the same way, and the content.
fn reference_tree_hash<'a>(files: impl IntoIterator<Item = (&'a str, &'a [u8])>) -> [u8; 32] {
    let mut hasher = Sha256::new();
    for (path, bytes) in files {
        hasher.update(u64::try_from(path.len()).expect("a length").to_be_bytes());
        hasher.update(path.as_bytes());
        hasher.update(u64::try_from(bytes.len()).expect("a length").to_be_bytes());
        hasher.update(bytes);
    }
    hasher.finalize().into()
}

#[test]
fn the_tree_hash_is_the_sha_256_of_the_lengths_and_bytes_of_every_path_and_file_in_path_order() {
    let corpus = generated();
    let expected = reference_tree_hash(
        corpus
            .files()
            .iter()
            .map(|(path, bytes)| (path.as_str(), bytes.as_slice())),
    );
    assert_eq!(corpus.tree_hash(), expected);

    let out = generated_into("tree-hash");
    assert_eq!(dir_tree_hash(&out).expect("a tree"), expected);
    fs::write(out.join("LICENSE"), "not owned").expect("a licence");
    assert_eq!(
        dir_tree_hash(&out).expect("a tree"),
        expected,
        "what the emitter does not own is not hashed"
    );

    let path = "TV-R/R-001/input/receipt.json";
    let mut bytes = fs::read(out.join(path)).expect("a receipt");
    bytes.push(b'\n');
    fs::write(out.join(path), &bytes).expect("a changed receipt");
    let mut files = corpus.files().clone();
    files.insert(path.to_owned(), bytes);
    assert_eq!(
        dir_tree_hash(&out).expect("a tree"),
        reference_tree_hash(
            files
                .iter()
                .map(|(path, bytes)| (path.as_str(), bytes.as_slice()))
        )
    );
    assert_ne!(dir_tree_hash(&out).expect("a tree"), expected);
}

#[test]
fn reading_the_owned_entries_of_a_path_that_is_not_a_directory_is_an_error_and_of_an_absent_one_is_empty()
 {
    let base = scratch("read-owned");
    let file = base.join("file");
    fs::write(&file, "a file").expect("a file");
    let error = read_owned(&file).expect_err("nothing can be read below a file");
    assert!(
        error.to_string().contains(&file.display().to_string()),
        "the error names the path: {error}"
    );
    assert!(dir_tree_hash(&file).is_err());
    assert!(
        read_owned(&base.join("absent"))
            .expect("an absent tree")
            .is_empty()
    );
}

#[test]
fn generation_creates_the_output_directory_and_its_parents_and_writes_only_the_corpus() {
    let base = scratch("created");
    let out = base.join("parent/child/out");
    generated().write(&out).expect("the corpus is written");
    let mut top: Vec<String> = fs::read_dir(&out)
        .expect("the output directory")
        .map(|entry| {
            entry
                .expect("an entry")
                .file_name()
                .to_string_lossy()
                .into_owned()
        })
        .collect();
    top.sort();
    let mut owned: Vec<String> = OWNED.iter().map(|name| (*name).to_owned()).collect();
    owned.sort();
    assert_eq!(
        top, owned,
        "the output holds the owned entries and nothing else"
    );
    let written: Vec<(String, Vec<u8>)> = tree(&out)
        .into_iter()
        .filter(|(path, _)| !path.ends_with('/'))
        .collect();
    let expected: Vec<(String, Vec<u8>)> = generated()
        .files()
        .iter()
        .map(|(path, bytes)| (path.clone(), bytes.clone()))
        .collect();
    assert_eq!(written, expected, "every file is the generated one");
}

#[cfg(unix)]
#[test]
fn generation_creates_the_output_directory_and_every_directory_inside_it_owner_only() {
    use std::os::unix::fs::PermissionsExt;
    let base = scratch("owner-only");
    let out = base.join("parent/out");
    generated().write(&out).expect("the corpus is written");
    let mut checked = 0;
    for (path, _) in tree(&out) {
        let Some(relative) = path.strip_suffix('/') else {
            continue;
        };
        let dir = if relative.is_empty() {
            out.clone()
        } else {
            out.join(relative)
        };
        let mode = fs::symlink_metadata(&dir)
            .expect("a directory")
            .permissions()
            .mode();
        assert_eq!(mode & 0o777, 0o700, "{} is owner-only", dir.display());
        checked += 1;
    }
    assert!(
        checked > 100,
        "the output and its subdirectories: {checked}"
    );
}

#[test]
fn generation_refuses_an_existing_directory() {
    let base = scratch("refuse-dir");
    let out = base.join("out");
    fs::create_dir_all(out.join("TV-R")).expect("an old entry");
    fs::write(out.join("TV-R/old.txt"), "old").expect("a marker");
    fs::write(out.join("LICENSE"), "kept").expect("a licence");
    assert_refused(&base, &out);

    let empty = scratch("refuse-empty-dir");
    fs::create_dir(empty.join("out")).expect("an empty directory");
    assert_refused(&empty, &empty.join("out"));
}

#[test]
fn generation_that_fails_for_another_reason_does_not_say_that_the_path_exists() {
    let base = scratch("refuse-long-name");
    let out = base.join("x".repeat(300));
    let before = tree(&base);
    let error = generated()
        .write(&out)
        .expect_err("a name beyond the limit of the filesystem cannot be created");
    let text = error.to_string();
    assert!(text.contains("cannot create"), "{text}");
    assert!(!text.contains("already exists"), "{text}");
    assert_eq!(before, tree(&base), "the library wrote nothing");

    let output = emitter([OsStr::new("generate"), OsStr::new("--out"), out.as_os_str()]);
    assert_eq!(output.status.code(), Some(2), "the command fails with 2");
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(stderr.contains("cannot create"), "{stderr}");
    assert!(!stderr.contains("already exists"), "{stderr}");
}

#[test]
fn generation_refuses_an_existing_file() {
    let base = scratch("refuse-file");
    let out = base.join("out");
    fs::write(&out, "a file").expect("a file");
    assert_refused(&base, &out);
}

#[cfg(unix)]
#[test]
fn generation_refuses_a_live_symlink() {
    use std::os::unix::fs::symlink;
    let base = scratch("refuse-live-link");
    let elsewhere = base.join("elsewhere");
    fs::create_dir_all(elsewhere.join("inner")).expect("elsewhere");
    fs::write(elsewhere.join("keep.txt"), "kept").expect("a file");
    let to_dir = base.join("to-dir");
    symlink(&elsewhere, &to_dir).expect("a link to a directory");
    assert_refused(&base, &to_dir);
    let to_file = base.join("to-file");
    symlink(elsewhere.join("keep.txt"), &to_file).expect("a link to a file");
    assert_refused(&base, &to_file);
}

#[cfg(unix)]
#[test]
fn generation_refuses_a_dangling_symlink() {
    use std::os::unix::fs::symlink;
    let base = scratch("refuse-dangling-link");
    let (gone, out) = (base.join("gone"), base.join("out"));
    symlink(&gone, &out).expect("a dangling link");
    assert_refused(&base, &out);
    assert!(
        fs::symlink_metadata(&gone).is_err(),
        "nothing was created behind the link"
    );
}

#[test]
fn check_accepts_a_generated_tree_ignores_what_is_not_owned_and_writes_nothing() {
    let out = generated_into("check-accepts");
    fs::write(out.join("LICENSE"), "kept").expect("a licence");
    let before = tree(&out);
    assert_eq!(generated().compare(&out).expect("a readable tree"), None);
    let output = check(&out);
    assert_eq!(
        output.status.code(),
        Some(0),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert_eq!(before, tree(&out), "the check wrote nothing");
}

fn assert_reported(out: &Path, expected: &Difference, path: &str) {
    assert_eq!(
        generated().compare(out).expect("a readable tree").as_ref(),
        Some(expected)
    );
    let before = tree(out);
    let output = check(out);
    assert_eq!(output.status.code(), Some(1), "a difference exits with 1");
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(stderr.contains(path), "the check names {path}: {stderr}");
    assert_eq!(before, tree(out), "the check wrote nothing");
}

#[test]
fn check_detects_a_changed_owned_file() {
    let out = generated_into("check-changed");
    let path = "TV-R/R-001/input/receipt.json";
    let mut bytes = fs::read(out.join(path)).expect("a receipt");
    bytes.push(b'\n');
    fs::write(out.join(path), bytes).expect("a changed receipt");
    assert_reported(&out, &Difference::Changed(path.to_owned()), path);
}

#[test]
fn check_detects_a_missing_owned_file() {
    let out = generated_into("check-missing");
    let path = "keys/seeds.json";
    fs::remove_file(out.join(path)).expect("a removed file");
    assert_reported(&out, &Difference::Missing(path.to_owned()), path);

    let whole = generated_into("check-missing-entry");
    fs::remove_dir_all(whole.join("TV-C")).expect("a removed entry");
    let first = generated()
        .files()
        .keys()
        .find(|path| path.starts_with("TV-C/"))
        .expect("a TV-C file")
        .clone();
    assert_reported(&whole, &Difference::Missing(first.clone()), &first);
}

#[test]
fn check_detects_an_extra_owned_file() {
    let out = generated_into("check-extra");
    let path = "TV-R/R-001/input/extra.json";
    fs::write(out.join(path), "{}").expect("an extra file");
    assert_reported(&out, &Difference::Extra(path.to_owned()), path);
}

#[test]
fn check_reports_the_first_difference_in_path_order() {
    let out = generated_into("check-first");
    fs::remove_file(out.join("README.md")).expect("a removed file");
    fs::write(out.join("MANIFEST.json"), "{}").expect("a changed file");
    fs::write(out.join("keys/zz-extra"), "").expect("an extra file");
    assert_reported(
        &out,
        &Difference::Changed("MANIFEST.json".to_owned()),
        "MANIFEST.json",
    );
}

#[test]
fn check_of_a_directory_that_does_not_exist_is_an_error() {
    let base = scratch("check-absent");
    let absent = base.join("absent");
    assert!(generated().compare(&absent).is_err());
    let output = check(&absent);
    assert_eq!(output.status.code(), Some(2));
    assert!(
        String::from_utf8_lossy(&output.stderr).contains(&absent.display().to_string()),
        "the error names the path"
    );
    assert!(!absent.exists(), "the check created nothing");
}

#[test]
fn the_command_rejects_unknown_arguments_and_the_removed_flag() {
    let base = scratch("usage");
    let out = base.join("out");
    for arguments in [
        vec![
            OsStr::new("generate"),
            OsStr::new("--resolve-out-link"),
            OsStr::new("--out"),
            out.as_os_str(),
        ],
        vec![OsStr::new("generate")],
        vec![OsStr::new("check")],
        vec![OsStr::new("check"), OsStr::new("--out"), out.as_os_str()],
        vec![
            OsStr::new("generate"),
            OsStr::new("--against"),
            out.as_os_str(),
        ],
        vec![],
    ] {
        let output = emitter(&arguments);
        assert_eq!(output.status.code(), Some(64), "{arguments:?}");
        assert!(!out.exists(), "{arguments:?} wrote nothing");
    }
}

#[test]
fn help_says_how_to_regenerate_the_committed_corpus() {
    let output = emitter(["--help"]);
    assert_eq!(output.status.code(), Some(0));
    let text = String::from_utf8_lossy(&output.stdout);
    for needle in [
        "generate --out",
        "check --against",
        "does not exist",
        "diff",
        "LICENSE",
        "vectors",
        "TV-P",
        "TV-S",
    ] {
        assert!(text.contains(needle), "{needle}: {text}");
    }
    assert!(!text.contains("--resolve-out-link"), "{text}");
    let readme = String::from_utf8_lossy(&generated().files()["README.md"]).into_owned();
    for needle in ["generate --out", "check --against", "diff", "LICENSE"] {
        assert!(readme.contains(needle), "README.md: {needle}");
    }
    assert!(!readme.contains("--resolve-out-link"), "README.md");
}

#[test]
fn the_readme_of_the_corpus_says_which_results_an_entry_has_and_that_the_runner_refuses_others() {
    let readme = String::from_utf8_lossy(&generated().files()["README.md"]).into_owned();
    for needle in [
        "`result` is `valid`, `invalid`, `indeterminate` or `trust_error`",
        "`glemo-verify vectors run` compares the result of each report with it",
        "refuses a manifest whose entry has no `result` or has one that is none of these",
    ] {
        assert!(readme.contains(needle), "README.md: {needle}");
    }
}

#[test]
fn manifest_lists_every_vector_directory() {
    let out = generated_into("listed");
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
                entry["deferred"]["feature"].as_str().is_some(),
                "{id} names the feature that will cover it"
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
        assert_eq!(
            entry["code"].is_null(),
            result == "valid" || result == "indeterminate",
            "{id}: the code"
        );
        assert!(entry["warnings"].is_array(), "{id}: warnings");
        assert!(entry.get("exit_code").is_some(), "{id}: exit_code");
    }

    let mut on_disk = BTreeSet::new();
    for suite in ["TV-C", "TV-K", "TV-R", "TV-P", "TV-S"] {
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
    let presentations: Vec<String> = (1..=13).map(|n| format!("P-{n:03}")).collect();
    assert_eq!(ids("TV-P"), presentations, "P-001 to P-013, none missing");
    let statuses: Vec<String> = (1..=26).map(|n| format!("S-{n:03}")).collect();
    assert_eq!(ids("TV-S"), statuses, "S-001 to S-026, none missing");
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
        if entry.get("deferred").is_some()
            || !["TV-R", "TV-P", "TV-S"].contains(&entry["suite"].as_str().expect("a suite"))
        {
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
            "indeterminate" => {
                assert_eq!(entry["exit_code"], 2, "{id}");
                assert!(entry["code"].is_null(), "{id}");
                assert_eq!(entry["suite"], "TV-S", "{id}");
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
        "holder/key-binding",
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
    let before = tree(&root);
    let difference = generated().compare(&root).expect("the committed vectors");
    assert!(
        difference.is_none(),
        "{}",
        difference.expect("a difference")
    );
    let output = check(&root);
    assert_eq!(
        output.status.code(),
        Some(0),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(root.join("LICENSE").is_file(), "the licence is kept");
    assert_eq!(before, tree(&root), "the committed vectors are not written");
}

#[test]
fn every_receipt_vector_has_the_exit_code_of_the_manifest() {
    let manifest = manifest();
    let mut checked = 0;
    for entry in manifest["vectors"].as_array().expect("an array") {
        let suite = entry["suite"].as_str().expect("a suite");
        if !["TV-R", "TV-P", "TV-S"].contains(&suite) || entry.get("deferred").is_some() {
            continue;
        }
        let id = entry["id"].as_str().expect("an id");
        let path = format!("{suite}/{id}/expected/exit_code");
        let written = generated()
            .files()
            .get(&path)
            .unwrap_or_else(|| panic!("{path}"));
        assert_eq!(
            written.as_slice(),
            format!("{}\n", entry["exit_code"]).as_bytes(),
            "{id}"
        );
        let report = generated()
            .files()
            .get(&format!("{suite}/{id}/expected/report.json"))
            .unwrap_or_else(|| panic!("{id}: the report is frozen with the verifier"));
        let parsed: Value = serde_json::from_slice(report).expect("the report is JSON");
        assert_eq!(parsed["result"], entry["result"], "{id}");
        checked += 1;
    }
    assert_eq!(checked, 45 + 13 + 26);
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

#[test]
fn a_fixture_readme_names_the_audience_option_only_when_its_options_file_holds_it() {
    let files = generated().files();
    let mut checked = 0_usize;
    for (path, bytes) in files {
        let Some(dir) = path
            .strip_suffix("/input/options.json")
            .filter(|dir| dir.starts_with("fixtures/"))
        else {
            continue;
        };
        let options: Value = serde_json::from_slice(bytes).expect("options");
        let readme = String::from_utf8_lossy(
            files
                .get(&format!("{dir}/README.md"))
                .unwrap_or_else(|| panic!("{dir} has a README")),
        )
        .into_owned();
        let holds = options.get("i_am_audience").is_some();
        let names_the_option = readme.contains("`i_am_audience`");
        assert_eq!(
            names_the_option, holds,
            "{dir}: the README says the audience option is in options.json exactly when it is"
        );
        let holds_the_clock_and_the_audience = readme.contains("holds the clock and the audience");
        assert!(
            !holds_the_clock_and_the_audience || holds,
            "{dir}: the README describes an audience option that options.json lacks"
        );
        checked += 1;
    }
    assert_eq!(checked, 1, "the one fixture was checked");
}

fn presentation(id: &str, name: &str) -> &'static Vec<u8> {
    let path = format!("TV-P/{id}/{name}");
    generated()
        .files()
        .get(&path)
        .unwrap_or_else(|| panic!("{path} is generated"))
}

fn presentation_json(id: &str, name: &str) -> Value {
    serde_json::from_slice(presentation(id, name)).unwrap_or_else(|_| panic!("{id}/{name} is JSON"))
}

fn claims_of(receipt: &Value) -> Value {
    serde_json::from_slice(&base64_decode(
        receipt["payload"].as_str().expect("payload"),
    ))
    .expect("claims")
}

fn kb_jwt_of(receipt: &Value) -> Option<String> {
    receipt["signatures"][0]["header"]["kb_jwt"]
        .as_str()
        .map(str::to_owned)
}

struct Token {
    header: Value,
    claims: Value,
    signing_input: String,
    signature: Vec<u8>,
}

fn token(text: &str) -> Token {
    let parts: Vec<&str> = text.split('.').collect();
    assert_eq!(parts.len(), 3, "a compact JWS");
    Token {
        header: serde_json::from_slice(&base64_decode(parts[0])).expect("a header"),
        claims: serde_json::from_slice(&base64_decode(parts[1])).expect("claims"),
        signing_input: format!("{}.{}", parts[0], parts[1]),
        signature: base64_decode(parts[2]),
    }
}

fn signature_verifies(token: &Token) -> bool {
    use p256::ecdsa::signature::Verifier as _;
    let jwk = &token.header["jwk"];
    let mut point = vec![4u8];
    point.extend(base64_decode(jwk["x"].as_str().expect("x")));
    point.extend(base64_decode(jwk["y"].as_str().expect("y")));
    let key = p256::ecdsa::VerifyingKey::from_sec1_bytes(&point).expect("a P-256 key");
    let Ok(signature) = p256::ecdsa::Signature::from_slice(&token.signature) else {
        return false;
    };
    key.verify(token.signing_input.as_bytes(), &signature)
        .is_ok()
}

/// RFC 7638 thumbprint of an EC P-256 JWK.
fn jwk_thumbprint(jwk: &Value) -> String {
    thumbprint(&format!(
        r#"{{"crv":"P-256","kty":"EC","x":"{}","y":"{}"}}"#,
        jwk["x"].as_str().expect("x"),
        jwk["y"].as_str().expect("y")
    ))
}

/// The `sd_hash` of the presentation of `receipt` with `disclosures` in that order, from the text of RFC 9901 section 8.1
/// and not from the code under test.
fn sd_hash_of(receipt: &Value, disclosures: &[&str]) -> String {
    let first = &receipt["signatures"][0];
    let mut text = format!(
        "{}.{}.{}~",
        first["protected"].as_str().expect("protected"),
        receipt["payload"].as_str().expect("payload"),
        first["signature"].as_str().expect("signature")
    );
    for disclosure in disclosures {
        text.push_str(disclosure);
        text.push('~');
    }
    b64(&Sha256::digest(text.as_bytes()))
}

fn carried(receipt: &Value) -> Vec<String> {
    receipt["signatures"][0]["header"]["disclosures"]
        .as_array()
        .map(|list| {
            list.iter()
                .map(|text| text.as_str().expect("a disclosure").to_owned())
                .collect()
        })
        .unwrap_or_default()
}

fn holder_kid() -> String {
    let seeds: Value = serde_json::from_slice(&generated().files()["keys/seeds.json"])
        .expect("the seeds are JSON");
    seeds["keys"]
        .as_array()
        .expect("an array")
        .iter()
        .find(|key| key["label"] == "holder/key-binding")
        .expect("the holder key is published")["kid"]
        .as_str()
        .expect("a kid")
        .to_owned()
}

fn report_check<'a>(report: &'a Value, id: &str) -> &'a Value {
    report["checks"]
        .as_array()
        .expect("checks")
        .iter()
        .find(|check| check["id"] == id)
        .unwrap_or_else(|| panic!("a {id} check"))
}

/// The id, the result, the first fatal code, the warnings and the exit code that section 6.6 gives a vector.
type Expected<'a> = (&'a str, &'a str, Option<&'a str>, &'a [&'a str], u8);

#[test]
fn the_tv_p_vectors_give_the_result_of_section_6_6_when_the_verifier_runs_on_their_inputs() {
    use glemo_verify_core::trust::TrustBundle;
    use glemo_verify_core::{Inputs, VerifyOptions, verify_receipt};
    let manifest = manifest();
    let expected: [Expected; 13] = [
        ("P-001", "valid", None, &[], 0),
        ("P-002", "valid", None, &[], 0),
        ("P-003", "invalid", Some("E_DISCLOSURE_DIGEST"), &[], 1),
        ("P-004", "invalid", Some("E_DISCLOSURE_DIGEST"), &[], 1),
        ("P-005", "invalid", Some("E_DISCLOSURE_COLLISION"), &[], 1),
        ("P-006", "valid", None, &["W_SALT_SHORT"], 0),
        ("P-007", "valid", None, &[], 0),
        ("P-008", "invalid", Some("E_KB_JWT"), &[], 1),
        ("P-009", "invalid", Some("E_KB_JWT"), &[], 1),
        ("P-010", "invalid", Some("E_KB_JWT"), &[], 1),
        ("P-011", "invalid", Some("E_KB_REQUIRED"), &[], 1),
        ("P-012", "valid", None, &[], 0),
        ("P-013", "valid", None, &[], 0),
    ];
    for (id, result, code, warnings, exit) in expected {
        let entry = manifest["vectors"]
            .as_array()
            .expect("an array")
            .iter()
            .find(|entry| entry["suite"] == "TV-P" && entry["id"] == id)
            .unwrap_or_else(|| panic!("{id} is listed"));
        assert_eq!(entry["result"], result, "{id}");
        assert_eq!(entry["code"], code.map_or(Value::Null, Value::from), "{id}");
        assert_eq!(entry["warnings"], serde_json::json!(warnings), "{id}");
        assert_eq!(entry["exit_code"], exit, "{id}");
        assert_eq!(entry["command"], "receipt", "{id}");
        assert_eq!(
            presentation(id, "expected/exit_code").as_slice(),
            format!("{exit}\n").as_bytes(),
            "{id}"
        );

        let options = presentation_json(id, "input/options.json");
        let mut verify = VerifyOptions::new(options["now"].as_u64().expect("now"));
        verify.expected_aud = options["expected_aud"].as_str().map(str::to_owned);
        verify.expected_nonce = options["expected_nonce"].as_str().map(str::to_owned);
        verify.i_am_audience = options["i_am_audience"].as_bool().unwrap_or(false);
        let pin: [u8; 32] =
            base64_decode(String::from_utf8_lossy(presentation(id, "input/pin")).trim())
                .try_into()
                .expect("a 32-byte pin");
        let bundle = TrustBundle::from_anchor(presentation(id, "input/trust.json"), &pin)
            .expect("the pinned bundle");
        let report = verify_receipt(
            presentation(id, "input/receipt.json"),
            &Inputs::new(&bundle),
            &verify,
        );
        assert_eq!(
            report.to_json().as_bytes(),
            presentation(id, "expected/report.json").as_slice(),
            "{id}: the frozen report is the report of the verifier"
        );
        assert_eq!(report.exit_code(), exit, "{id}");

        let frozen = presentation_json(id, "expected/report.json");
        assert_eq!(frozen["result"], result, "{id}");
        let failed = frozen["checks"]
            .as_array()
            .expect("checks")
            .iter()
            .find(|check| check["status"] == "fail");
        assert_eq!(
            failed.map(|check| check["code"].clone()),
            code.map(Value::from),
            "{id}: the first failing check"
        );
        let warned: Vec<&str> = frozen["checks"]
            .as_array()
            .expect("checks")
            .iter()
            .filter(|check| check["status"] == "warn")
            .filter_map(|check| check["code"].as_str())
            .collect();
        assert_eq!(warned, warnings, "{id}: the warnings");
    }
}

#[test]
fn p_001_discloses_everything_and_p_002_is_p_001_with_fewer_disclosures() {
    let (all, some) = (
        presentation_json("P-001", "input/receipt.json"),
        presentation_json("P-002", "input/receipt.json"),
    );
    assert_eq!(all["payload"], some["payload"], "the same payload");
    for index in 0..2 {
        assert_eq!(
            all["signatures"][index]["protected"], some["signatures"][index]["protected"],
            "signature {index}: the same protected header"
        );
        assert_eq!(
            all["signatures"][index]["signature"], some["signatures"][index]["signature"],
            "signature {index}: the same signature"
        );
    }
    let (full, partial) = (carried(&all), carried(&some));
    assert!(
        partial.len() < full.len() && !partial.is_empty(),
        "{partial:?}"
    );
    assert!(partial.iter().all(|text| full.contains(text)));
    for name in ["input/trust.json", "input/pin", "input/options.json"] {
        assert_eq!(
            presentation("P-001", name),
            presentation("P-002", name),
            "{name}"
        );
    }

    let (full_report, partial_report) = (
        presentation_json("P-001", "expected/report.json"),
        presentation_json("P-002", "expected/report.json"),
    );
    let (full_claims, partial_claims) = (&full_report["claims"], &partial_report["claims"]);
    assert!(full_claims["sub"].is_string(), "P-001 shows the pseudonym");
    assert!(partial_claims.get("sub").is_none(), "P-002 does not");
    let values = |claims: &Value| -> Vec<i64> {
        claims["evidence"]
            .as_array()
            .expect("evidence")
            .iter()
            .flat_map(|item| item["selectors"].as_array().expect("selectors").clone())
            .filter_map(|selector| selector["value"].as_i64())
            .collect()
    };
    assert_eq!(values(full_claims), [3_600_000, 96_000, 180_000]);
    assert_eq!(
        values(partial_claims),
        [3_600_000],
        "only the income was disclosed"
    );
    assert!(
        report_check(&partial_report, "disclosures")["detail"]
            .as_str()
            .is_some_and(|detail| detail.starts_with(&format!("{} disclosures", partial.len())))
    );
}

#[test]
fn p_007_carries_a_key_binding_jwt_of_the_holder_for_this_verifier_and_this_presentation() {
    let receipt = presentation_json("P-007", "input/receipt.json");
    let options = presentation_json("P-007", "input/options.json");
    let text = kb_jwt_of(&receipt).expect("a kb_jwt in signatures[0].header");
    assert!(
        receipt["signatures"][1]["header"].is_null(),
        "only the first signature has a header"
    );
    let kb = token(&text);

    assert_eq!(kb.header["typ"], "kb+jwt");
    assert_eq!(kb.header["alg"], "ES256");
    let jwk = &kb.header["jwk"];
    assert!(jwk.get("d").is_none(), "a public key");
    let members: BTreeSet<&str> = kb
        .header
        .as_object()
        .expect("an object")
        .keys()
        .map(String::as_str)
        .collect();
    assert_eq!(members, BTreeSet::from(["alg", "jwk", "typ"]));
    assert!(signature_verifies(&kb), "the holder really signed it");
    assert_eq!(kb.signature.len(), 64);

    let claims = claims_of(&receipt);
    assert_eq!(claims["cnf"], serde_json::json!({"jkt": holder_kid()}));
    assert_eq!(
        jwk_thumbprint(jwk),
        holder_kid(),
        "cnf.jkt is the RFC 7638 thumbprint of the header jwk"
    );

    let members: BTreeSet<&str> = kb
        .claims
        .as_object()
        .expect("an object")
        .keys()
        .map(String::as_str)
        .collect();
    assert_eq!(members, BTreeSet::from(["aud", "iat", "nonce", "sd_hash"]));
    assert_eq!(kb.claims["aud"], options["expected_aud"]);
    assert_eq!(kb.claims["nonce"], options["expected_nonce"]);
    let nonce = kb.claims["nonce"].as_str().expect("a nonce");
    assert!(
        nonce.chars().filter(char::is_ascii_hexdigit).count() >= 32,
        "a nonce of at least 128 bits: {nonce}"
    );
    let (iat, now) = (
        kb.claims["iat"].as_u64().expect("iat"),
        options["now"].as_u64().expect("now"),
    );
    assert!(
        iat <= now && now - iat <= 300,
        "iat {iat} is within the skew of the clock {now}"
    );
    assert_eq!(options["max_skew"], 300);

    let disclosures = carried(&receipt);
    assert!(disclosures.len() >= 2, "two disclosures make an order");
    let order: Vec<&str> = disclosures.iter().map(String::as_str).collect();
    assert_eq!(kb.claims["sd_hash"], sd_hash_of(&receipt, &order).as_str());
}

#[test]
fn p_008_and_p_009_are_p_007_with_another_expected_value() {
    let seven = presentation("P-007", "input/receipt.json");
    let options = |id: &str| presentation_json(id, "input/options.json");
    let base = options("P-007");
    for (id, name, other) in [
        ("P-008", "expected_nonce", "expected_aud"),
        ("P-009", "expected_aud", "expected_nonce"),
    ] {
        assert_eq!(
            presentation(id, "input/receipt.json"),
            seven,
            "{id}: the very same presentation"
        );
        for file in ["input/trust.json", "input/pin"] {
            assert_eq!(
                presentation(id, file),
                presentation("P-007", file),
                "{id}: {file}"
            );
        }
        let changed = options(id);
        assert_ne!(changed[name], base[name], "{id}: {name} differs");
        assert!(
            changed[name]
                .as_str()
                .is_some_and(|value| !value.is_empty()),
            "{id}"
        );
        assert_eq!(
            changed[other], base[other],
            "{id}: {other} is the one the token carries"
        );
        let mut same = changed.clone();
        same[name] = base[name].clone();
        assert_eq!(same, base, "{id}: nothing else differs");
    }
    let nonce_of_nine = options("P-009")["expected_nonce"]
        .as_str()
        .map(str::to_owned);
    let kb =
        token(&kb_jwt_of(&presentation_json("P-007", "input/receipt.json")).expect("a kb_jwt"));
    assert_eq!(nonce_of_nine.as_deref(), kb.claims["nonce"].as_str());
    let other_nonce = options("P-008")["expected_nonce"]
        .as_str()
        .expect("a nonce")
        .to_owned();
    assert!(
        other_nonce.chars().filter(char::is_ascii_hexdigit).count() >= 32,
        "the other nonce has at least 128 bits too"
    );
}

#[test]
fn p_010_differs_from_p_007_only_in_the_sd_hash_and_therefore_the_signature() {
    let (seven, ten) = (
        presentation_json("P-007", "input/receipt.json"),
        presentation_json("P-010", "input/receipt.json"),
    );
    let mut without_token = (seven.clone(), ten.clone());
    for receipt in [&mut without_token.0, &mut without_token.1] {
        receipt["signatures"][0]["header"]
            .as_object_mut()
            .expect("a header")
            .remove("kb_jwt");
    }
    assert_eq!(
        without_token.0, without_token.1,
        "everything but the kb_jwt is the same"
    );
    for name in ["input/options.json", "input/trust.json", "input/pin"] {
        assert_eq!(
            presentation("P-007", name),
            presentation("P-010", name),
            "{name}"
        );
    }

    let (a, b) = (
        token(&kb_jwt_of(&seven).expect("a kb_jwt")),
        token(&kb_jwt_of(&ten).expect("a kb_jwt")),
    );
    assert_eq!(a.header, b.header);
    let mut left = a.claims.clone();
    let mut right = b.claims.clone();
    for claims in [&mut left, &mut right] {
        claims.as_object_mut().expect("claims").remove("sd_hash");
    }
    assert_eq!(left, right, "aud, iat and nonce are the same");
    assert_ne!(a.claims["sd_hash"], b.claims["sd_hash"]);
    assert_ne!(a.signature, b.signature);
    assert!(
        signature_verifies(&a) && signature_verifies(&b),
        "both are signed for real"
    );

    let disclosures = carried(&seven);
    let reversed: Vec<&str> = disclosures.iter().rev().map(String::as_str).collect();
    assert_eq!(
        b.claims["sd_hash"],
        sd_hash_of(&seven, &reversed).as_str(),
        "the other order"
    );
    assert_ne!(
        reversed,
        disclosures.iter().map(String::as_str).collect::<Vec<_>>()
    );
}

#[test]
fn the_holder_bound_vectors_p_011_and_p_012_use_the_thumbprint_of_the_holder_key() {
    let (bound, audience) = (
        presentation_json("P-011", "input/receipt.json"),
        presentation_json("P-012", "input/receipt.json"),
    );
    assert_eq!(bound, audience, "one receipt");
    for name in ["input/trust.json", "input/pin"] {
        assert_eq!(
            presentation("P-011", name),
            presentation("P-012", name),
            "{name}"
        );
    }
    assert!(kb_jwt_of(&bound).is_none(), "no key binding is given");
    assert_eq!(
        claims_of(&bound)["cnf"],
        serde_json::json!({"jkt": holder_kid()})
    );
    let (without, with) = (
        presentation_json("P-011", "input/options.json"),
        presentation_json("P-012", "input/options.json"),
    );
    assert!(without.get("i_am_audience").is_none());
    assert_eq!(with["i_am_audience"], true);
    assert!(without.get("expected_aud").is_none() && with.get("expected_aud").is_none());
    let mut audience_removed = with.clone();
    audience_removed
        .as_object_mut()
        .expect("options")
        .remove("i_am_audience");
    assert_eq!(audience_removed, without, "only i_am_audience differs");
    for name in [
        "TV-R/R-001/input/options.json",
        "TV-R/R-004/input/options.json",
    ] {
        let options: Value = serde_json::from_slice(&generated().files()[name]).expect("options");
        assert!(
            options.get("i_am_audience").is_none(),
            "{name} keeps its bytes"
        );
    }
    let key_binding = |id: &str| -> Value {
        report_check(
            &presentation_json(id, "expected/report.json"),
            "key_binding",
        )
        .clone()
    };
    assert_eq!(key_binding("P-011")["status"], "fail");
    assert_eq!(key_binding("P-012")["status"], "skipped");
}

#[test]
fn p_013_presents_decoy_digests_that_no_disclosure_matches() {
    fn digests(value: &Value, out: &mut Vec<String>) {
        match value {
            Value::Object(members) => {
                for (name, member) in members {
                    if name == "_sd" {
                        out.extend(
                            member
                                .as_array()
                                .expect("_sd")
                                .iter()
                                .map(|digest| digest.as_str().expect("a digest").to_owned()),
                        );
                    } else {
                        digests(member, out);
                    }
                }
            }
            Value::Array(items) => items.iter().for_each(|item| digests(item, out)),
            _ => {}
        }
    }
    let decoys_of = |id: &str| -> usize {
        let receipt = presentation_json(id, "input/receipt.json");
        let mut listed = Vec::new();
        digests(&claims_of(&receipt), &mut listed);
        let matched: BTreeSet<String> = carried(&receipt)
            .iter()
            .map(|text| b64(&Sha256::digest(text.as_bytes())))
            .collect();
        assert_eq!(
            listed
                .iter()
                .filter(|digest| matched.contains(*digest))
                .count(),
            matched.len(),
            "{id}: every disclosure has a digest"
        );
        listed.len() - matched.len()
    };
    assert_eq!(decoys_of("P-001"), 2, "the base receipt carries two decoys");
    assert_eq!(
        decoys_of("P-013"),
        2 + 3 + 3,
        "P-013 adds three at the top and one in each of the three selectors"
    );
    let report = presentation_json("P-013", "expected/report.json");
    assert_eq!(report["result"], "valid");
    assert!(
        !String::from_utf8_lossy(presentation("P-013", "expected/report.json")).contains("_sd")
    );
}

#[test]
fn the_six_fixtures_that_became_vectors_left_the_fixtures_directory() {
    let files = generated().files();
    let fixtures: BTreeSet<&str> = files
        .keys()
        .filter_map(|path| path.strip_prefix("fixtures/"))
        .filter_map(|rest| rest.split('/').next())
        .collect();
    assert_eq!(
        fixtures,
        BTreeSet::from(["authorization-receipt-with-mandate"])
    );
    assert!(OWNED.contains(&"TV-P"));
}

#[test]
fn the_corpus_has_eighty_one_vector_directories() {
    let directories: BTreeSet<String> = generated()
        .files()
        .keys()
        .filter(|path| path.contains("/input/"))
        .map(|path| {
            path.split("/input/")
                .next()
                .expect("a directory")
                .to_owned()
        })
        .collect();
    assert_eq!(directories.len(), 97, "{directories:?}");
    for (suite, expected) in [
        ("TV-C", 5),
        ("TV-K", 7),
        ("TV-R", 45),
        ("TV-P", 13),
        ("TV-S", 26),
        ("fixtures", 1),
    ] {
        let count = directories
            .iter()
            .filter(|dir| dir.starts_with(&format!("{suite}/")))
            .count();
        assert_eq!(count, expected, "{suite}");
    }
}

#[test]
fn the_readmes_of_the_corpus_describe_the_presentation_vectors() {
    let files = generated().files();
    let text = |path: &str| String::from_utf8_lossy(&files[path]).into_owned();
    let top = text("README.md");
    assert!(top.contains("TV-P"), "README.md names TV-P");
    assert!(top.contains("P-001 to P-013"), "README.md");
    assert!(
        top.contains("vectors/TV-P"),
        "the regeneration steps replace TV-P"
    );
    let family = text("TV-P/README.md");
    for needle in [
        "expected_aud",
        "expected_nonce",
        "kb_jwt",
        "step 8",
        "step 9",
        "holder/key-binding",
    ] {
        assert!(family.contains(needle), "TV-P/README.md: {needle}");
    }
    for id in 1..=13 {
        let readme = text(&format!("TV-P/P-{id:03}/README.md"));
        assert!(readme.starts_with(&format!("# P-{id:03}: ")), "P-{id:03}");
    }
    for needle in [
        "two decoy digests",
        "base receipt",
        "six more",
        "top-level `_sd`",
    ] {
        assert!(family.contains(needle), "TV-P/README.md: {needle}");
    }
    assert!(text("TV-P/P-013/README.md").contains("six more"));
    assert!(text("TV-P/P-008/README.md").contains("expected_nonce"));
    assert!(text("TV-P/P-009/README.md").contains("expected_aud"));
}

const LIST_ENTRIES: usize = 262_144;
const LIST_IAT: u64 = 1_793_541_600;
const LIST_EXP: u64 = 1_793_628_000;
const LIST_TTL: u64 = 3_600;
const STATUS_IDS: [&str; 26] = [
    "S-001", "S-002", "S-003", "S-004", "S-005", "S-006", "S-007", "S-008", "S-009", "S-010",
    "S-011", "S-012", "S-013", "S-014", "S-015", "S-016", "S-017", "S-018", "S-019", "S-020",
    "S-021", "S-022", "S-023", "S-024", "S-025", "S-026",
];
const SHORT_ENTRIES: usize = 131_072;
const RECEIPT_IAT: u64 = 1_793_534_400;

fn status_file(id: &str, name: &str) -> &'static Vec<u8> {
    let path = format!("TV-S/{id}/{name}");
    generated()
        .files()
        .get(&path)
        .unwrap_or_else(|| panic!("{path} is generated"))
}

fn status_json(id: &str, name: &str) -> Value {
    serde_json::from_slice(status_file(id, name)).unwrap_or_else(|_| panic!("{id}/{name} is JSON"))
}

/// The General token of `id` as an object, or the compact token as its three parts.
fn token_parts(id: &str) -> (Option<Value>, Vec<String>) {
    let general = generated()
        .files()
        .get(&format!("TV-S/{id}/input/status-list.json"));
    match general {
        Some(bytes) => (
            Some(serde_json::from_slice(bytes).expect("JSON")),
            Vec::new(),
        ),
        None => {
            let text =
                String::from_utf8_lossy(status_file(id, "input/status-list.jwt")).into_owned();
            (None, text.split('.').map(str::to_owned).collect())
        }
    }
}

fn status_claims(id: &str) -> Value {
    let (general, compact) = token_parts(id);
    let payload = match general {
        Some(object) => object["payload"].as_str().expect("a payload").to_owned(),
        None => compact[1].clone(),
    };
    serde_json::from_slice(&base64_decode(&payload)).expect("claims")
}

fn inflated(claims: &Value) -> Vec<u8> {
    let stream = base64_decode(claims["status_list"]["lst"].as_str().expect("a lst"));
    miniz_oxide::inflate::decompress_to_vec_zlib(&stream).expect("a zlib stream")
}

fn receipt_idx(id: &str) -> usize {
    let receipt = status_json(id, "input/receipt.json");
    let claims = claims_of(&receipt);
    usize::try_from(
        claims["status"]["status_list"]["idx"]
            .as_u64()
            .expect("idx"),
    )
    .expect("idx")
}

/// The entry `idx` as section 4.1 of draft-ietf-oauth-status-list-21 defines it: the entries are packed from the least
/// significant bit of each byte, so entry `idx` of 2 bits starts at bit `idx * 2`.
fn draft_entry(list: &[u8], idx: usize) -> u8 {
    let bit = idx * 2;
    (list[bit / 8] >> (bit % 8)) & 3
}

#[test]
fn each_list_holds_262144_entries_and_the_entry_of_the_receipt_reads_the_state_the_vector_names() {
    for (id, state) in [
        ("S-001", 0),
        ("S-002", 1),
        ("S-003", 2),
        ("S-004", 2),
        ("S-005", 3),
        ("S-006", 0),
        ("S-007", 0),
        ("S-008", 0),
        ("S-009", 0),
        ("S-010", 0),
        ("S-011", 0),
        ("S-012", 0),
        ("S-013", 0),
        ("S-014", 0),
        ("S-015", 1),
        ("S-016", 3),
        ("S-017", 0),
        ("S-018", 0),
        ("S-019", 1),
        ("S-020", 0),
        ("S-021", 1),
        ("S-022", 0),
        ("S-023", 0),
        ("S-024", 0),
        ("S-025", 0),
        ("S-026", 0),
    ] {
        let claims = status_claims(id);
        let list = inflated(&claims);
        let idx = receipt_idx(id);
        if id == "S-020" {
            assert_eq!(list.len() * 4, SHORT_ENTRIES, "{id}");
            assert!(idx >= SHORT_ENTRIES, "{id}: the index is beyond the list");
            continue;
        }
        assert_eq!(list.len() * 4, LIST_ENTRIES, "{id}");
        assert!(idx < LIST_ENTRIES, "{id}: {idx}");
        assert_eq!(draft_entry(&list, idx), state, "{id}");
    }
}

#[test]
fn the_other_entries_follow_the_documented_pattern_in_every_list() {
    for id in STATUS_IDS {
        let list = inflated(&status_claims(id));
        let idx = receipt_idx(id);
        for entry in (0..list.len() * 4).filter(|entry| *entry != idx) {
            let expected = u8::try_from(entry % 3 + 1).expect("a state");
            assert_eq!(draft_entry(&list, entry), expected, "{id}: entry {entry}");
        }
    }
    let readme = String::from_utf8_lossy(&generated().files()["TV-S/README.md"]).into_owned();
    assert!(
        readme.contains("(j mod 3) + 1"),
        "TV-S/README.md states the pattern"
    );
}

#[test]
fn a_reader_with_the_wrong_index_bit_order_or_width_gets_another_state_in_the_four_state_vectors() {
    let vectors = [("S-001", 0_u8), ("S-002", 1), ("S-003", 2), ("S-005", 3)];
    let idx = receipt_idx("S-001");
    for (id, _) in vectors {
        assert_eq!(receipt_idx(id), idx, "one receipt");
    }
    let readings = |list: &[u8]| -> Vec<(String, Option<u8>)> {
        let mut found = Vec::new();
        for distance in 1..=8 {
            for wrong in [idx - distance, idx + distance] {
                found.push((format!("index {wrong}"), Some(draft_entry(list, wrong))));
            }
        }
        let in_byte = idx * 2 / 8;
        found.push((
            "most significant bits first".to_owned(),
            Some((list[in_byte] >> (6 - (idx * 2) % 8)) & 3),
        ));
        found.push((
            "one bit per entry".to_owned(),
            Some((list[idx / 8] >> (idx % 8)) & 1),
        ));
        found.push(("four bits per entry".to_owned(), list.get(idx / 2).copied()));
        found.push(("eight bits per entry".to_owned(), list.get(idx).copied()));
        found
    };
    type Readings = Vec<(String, Option<u8>)>;
    let lists: Vec<(u8, Readings)> = vectors
        .iter()
        .map(|(id, state)| (*state, readings(&inflated(&status_claims(id)))))
        .collect();
    for at in 0..lists[0].1.len() {
        let (what, first) = &lists[0].1[at];
        assert_ne!(*first, Some(0), "S-001 reading {what} does not read VALID");
        let differing = lists
            .iter()
            .filter(|(state, readings)| readings[at].1 != Some(*state))
            .count();
        assert!(differing >= 3, "reading {what} differs in {differing} of 4");
    }
}

fn claims_without(claims: &Value, names: &[&str]) -> Value {
    let mut copy = claims.clone();
    for name in names {
        match name.split_once('.') {
            Some((parent, child)) => {
                copy[parent]
                    .as_object_mut()
                    .expect("an object")
                    .remove(child);
            }
            None => {
                copy.as_object_mut().expect("an object").remove(*name);
            }
        }
    }
    copy
}

fn signatures_of(id: &str) -> Vec<(String, String)> {
    let (general, _) = token_parts(id);
    general.expect("a General token")["signatures"]
        .as_array()
        .expect("signatures")
        .iter()
        .map(|entry| {
            (
                entry["protected"].as_str().expect("protected").to_owned(),
                entry["signature"].as_str().expect("signature").to_owned(),
            )
        })
        .collect()
}

#[test]
fn s_002_s_003_and_s_005_differ_from_s_001_in_the_two_bits_of_the_entry_and_the_signatures_only() {
    let base = status_claims("S-001");
    let idx = receipt_idx("S-001");
    for (id, state) in [("S-002", 1_u8), ("S-003", 2), ("S-005", 3)] {
        let claims = status_claims(id);
        assert_eq!(
            claims_without(&claims, &["status_list.lst"]),
            claims_without(&base, &["status_list.lst"]),
            "{id}: every member but lst is S-001's"
        );
        assert_ne!(
            claims["status_list"]["lst"], base["status_list"]["lst"],
            "{id}"
        );
        let (list, reference) = (inflated(&claims), inflated(&base));
        assert_eq!(list.len(), reference.len(), "{id}");
        let differing: Vec<usize> = (0..list.len())
            .filter(|at| list[*at] != reference[*at])
            .collect();
        assert_eq!(differing, vec![idx * 2 / 8], "{id}: one byte differs");
        let shift = (idx * 2) % 8;
        assert_eq!(
            (list[differing[0]] ^ reference[differing[0]]) >> shift,
            state,
            "{id}: and only in the two bits of the entry"
        );
        assert_eq!(
            (list[differing[0]] ^ reference[differing[0]]) & !(3 << shift),
            0,
            "{id}"
        );
        let (own, other) = (signatures_of(id), signatures_of("S-001"));
        for (mine, theirs) in own.iter().zip(&other) {
            assert_eq!(mine.0, theirs.0, "{id}: the protected headers are S-001's");
            assert_ne!(mine.1, theirs.1, "{id}: the signatures differ");
        }
    }
}

#[test]
fn s_008_differs_from_s_001_in_sub_and_s_010_in_bits_and_nothing_else_but_the_signatures() {
    let base = status_claims("S-001");
    let moved = status_claims("S-008");
    assert_eq!(
        claims_without(&moved, &["sub"]),
        claims_without(&base, &["sub"])
    );
    assert_ne!(moved["sub"], base["sub"]);
    assert!(
        moved["sub"]
            .as_str()
            .expect("a sub")
            .starts_with("https://status.glemo.io/receipts/"),
        "the keys still cover it, so sub is the one thing that fails"
    );
    let narrow = status_claims("S-010");
    assert_eq!(
        claims_without(&narrow, &["status_list.bits"]),
        claims_without(&base, &["status_list.bits"])
    );
    assert_eq!(base["status_list"]["bits"], 2);
    assert_eq!(narrow["status_list"]["bits"], 1);
    for id in ["S-008", "S-010"] {
        let (own, other) = (signatures_of(id), signatures_of("S-001"));
        for (mine, theirs) in own.iter().zip(&other) {
            assert_eq!(mine.0, theirs.0, "{id}");
            assert_ne!(mine.1, theirs.1, "{id}");
        }
    }
}

#[test]
fn s_009_is_the_compact_es256_token_of_s_001_without_a_sig_policy() {
    let (general, parts) = token_parts("S-009");
    assert!(general.is_none());
    assert_eq!(parts.len(), 3, "a compact JWS");
    let header: Value = serde_json::from_slice(&base64_decode(&parts[0])).expect("a header");
    assert_eq!(header["alg"], "ES256");
    assert_eq!(header["typ"], "statuslist+jwt");
    let claims = status_claims("S-009");
    assert!(
        claims.get("sig_policy").is_none(),
        "no sig_policy in the payload"
    );
    let base = status_claims("S-001");
    assert!(base.get("sig_policy").is_some());
    assert_eq!(claims, claims_without(&base, &["sig_policy"]));
    assert!(!status_file("S-009", "input/status-list.jwt").ends_with(b"\n"));
}

#[test]
fn the_status_vectors_share_one_receipt_and_one_trust_bundle_and_differ_in_the_clock_and_options_they_name()
 {
    let reference = |name: &str| status_file("S-001", name);
    for id in STATUS_IDS {
        let shared: &[&str] = if matches!(id, "S-014" | "S-024" | "S-025") {
            &["input/receipt.json"]
        } else {
            &["input/receipt.json", "input/trust.json", "input/pin"]
        };
        for name in shared {
            assert_eq!(status_file(id, name), reference(name), "{id}/{name}");
        }
    }
    let base = status_json("S-001", "input/options.json");
    assert_eq!(base["now"], LIST_IAT + 1_800);
    for id in STATUS_IDS {
        let options = status_json(id, "input/options.json");
        let mut expected = base.clone();
        match id {
            "S-004" | "S-015" | "S-016" => expected["accept_suspended"] = true.into(),
            "S-006" => expected["now"] = (LIST_IAT + 2 * LIST_TTL).into(),
            "S-007" => {
                expected["now"] = (LIST_EXP + LIST_TTL).into();
                expected["require_status"] = true.into();
            }
            "S-018" => expected["status_max_age"] = 900.into(),
            "S-019" => expected["now"] = (LIST_EXP + LIST_TTL).into(),
            "S-021" => expected["now"] = (RECEIPT_IAT + 120).into(),
            "S-022" => {
                expected["now"] = (LIST_EXP + LIST_TTL).into();
                expected["historical"] = true.into();
            }
            "S-023" => expected["now"] = (LIST_IAT - 600).into(),
            _ => {}
        }
        assert_eq!(options, expected, "{id}");
    }
}

#[test]
fn every_vector_fixes_the_clock_so_that_it_exercises_its_own_rule_and_no_neighbouring_one() {
    let receipt_iat = 1_793_534_400_u64;
    let receipt_exp = receipt_iat + 30 * 86_400;
    for id in STATUS_IDS {
        let claims = status_claims(id);
        let options = status_json(id, "input/options.json");
        let now = options["now"].as_u64().expect("now");
        let skew = options["max_skew"].as_u64().expect("max_skew");
        assert_eq!(skew, 300, "{id}");
        assert!(
            now + skew < receipt_exp,
            "{id}: the receipt has not expired"
        );
        if id == "S-021" {
            let iat = RECEIPT_IAT - 1_800;
            assert_eq!(claims["iat"], iat, "{id}");
            assert_eq!(claims["exp"], iat + 86_400, "{id}");
            assert_eq!(claims["ttl"], LIST_TTL, "{id}");
            assert!(
                receipt_iat - iat > skew * 2,
                "{id}: older than the receipt by more than the skew"
            );
            assert!(
                now >= receipt_iat && now - iat + skew < LIST_TTL,
                "{id}: not stale, with the skew to spare"
            );
            assert!(now + skew < iat + 86_400, "{id}: not expired");
            continue;
        }
        assert_eq!(claims["iat"], LIST_IAT, "{id}");
        assert_eq!(claims["exp"], LIST_EXP, "{id}");
        assert_eq!(claims["ttl"], LIST_TTL, "{id}");
        if id == "S-023" {
            assert!(
                LIST_IAT - now >= skew * 2,
                "{id}: from the future by more than the skew"
            );
            continue;
        }
        assert!(
            LIST_IAT - receipt_iat > skew * 2,
            "{id}: the list is newer than the receipt"
        );
        assert!(
            now > LIST_IAT + skew,
            "{id}: the list is not from the future"
        );
        let age = now - LIST_IAT;
        match id {
            "S-006" => {
                assert!(age > LIST_TTL + skew, "{id}: stale by more than the skew");
                assert!(now + skew < LIST_EXP, "{id}: stale and not expired");
            }
            "S-018" => {
                assert!(age < LIST_TTL, "{id}: inside the ttl");
                assert!(
                    age > 900 + skew,
                    "{id}: beyond status_max_age by more than the skew"
                );
            }
            "S-007" | "S-019" | "S-022" => {
                assert!(
                    now > LIST_EXP + 2 * skew,
                    "{id}: expired by more than the skew"
                );
            }
            _ => {
                assert!(age + skew < LIST_TTL, "{id}: fresh with room to spare");
            }
        }
    }
}

#[test]
fn every_receipt_of_the_corpus_has_an_index_inside_a_list_of_262144_entries() {
    let mut checked = 0_usize;
    for (path, bytes) in generated().files() {
        if !path.ends_with("/input/receipt.json") {
            continue;
        }
        let receipt: Value = serde_json::from_slice(bytes).expect("a receipt");
        let claims = claims_of(&receipt);
        let idx = claims["status"]["status_list"]["idx"]
            .as_u64()
            .unwrap_or_else(|| panic!("{path} has an index"));
        assert!(idx < 262_144, "{path}: {idx}");
        checked += 1;
    }
    assert_eq!(checked, 45 + 13 + 26 + 1);
}

#[test]
fn the_tv_s_vectors_give_the_result_of_section_6_6_when_the_verifier_runs_on_their_inputs() {
    use glemo_verify_core::trust::TrustBundle;
    use glemo_verify_core::{Inputs, VerifyOptions, verify_receipt};
    let manifest = manifest();
    let expected: [Expected; 26] = [
        ("S-001", "valid", None, &[], 0),
        ("S-002", "invalid", Some("E_STATUS_INVALID"), &[], 1),
        ("S-003", "invalid", Some("E_STATUS_SUSPENDED"), &[], 1),
        ("S-004", "valid", None, &["W_STATUS_SUSPENDED"], 0),
        ("S-005", "invalid", Some("E_STATUS_CONSUMED"), &[], 1),
        ("S-006", "valid", None, &["W_STATUS_STALE"], 0),
        ("S-007", "indeterminate", None, &["W_STATUS_STALE"], 2),
        ("S-008", "invalid", Some("E_STATUS_TOKEN"), &[], 1),
        ("S-009", "valid", None, &["W_STATUS_CLASSICAL_ONLY"], 0),
        ("S-010", "invalid", Some("E_STATUS_TOKEN"), &[], 1),
        ("S-011", "invalid", Some("E_STATUS_TOKEN"), &[], 1),
        ("S-012", "invalid", Some("E_STATUS_TOKEN"), &[], 1),
        ("S-013", "invalid", Some("E_STATUS_TOKEN"), &[], 1),
        ("S-014", "invalid", Some("E_STATUS_TOKEN"), &[], 1),
        ("S-015", "invalid", Some("E_STATUS_INVALID"), &[], 1),
        ("S-016", "invalid", Some("E_STATUS_CONSUMED"), &[], 1),
        ("S-017", "invalid", Some("E_STATUS_TOKEN"), &[], 1),
        ("S-018", "valid", None, &["W_STATUS_STALE"], 0),
        (
            "S-019",
            "invalid",
            Some("E_STATUS_INVALID"),
            &["W_STATUS_STALE"],
            1,
        ),
        ("S-020", "invalid", Some("E_STATUS_TOKEN"), &[], 1),
        ("S-021", "valid", None, &[], 0),
        ("S-022", "valid", None, &["W_STATUS_STALE"], 0),
        ("S-023", "invalid", Some("E_STATUS_TOKEN"), &[], 1),
        ("S-024", "invalid", Some("E_STATUS_TOKEN"), &[], 1),
        ("S-025", "invalid", Some("E_STATUS_TOKEN"), &[], 1),
        ("S-026", "invalid", Some("E_STATUS_TOKEN"), &[], 1),
    ];
    for (id, result, code, warnings, exit) in expected {
        let entry = manifest["vectors"]
            .as_array()
            .expect("an array")
            .iter()
            .find(|entry| entry["suite"] == "TV-S" && entry["id"] == id)
            .unwrap_or_else(|| panic!("{id} is listed"));
        assert_eq!(entry["result"], result, "{id}");
        assert_eq!(entry["code"], code.map_or(Value::Null, Value::from), "{id}");
        assert_eq!(entry["warnings"], serde_json::json!(warnings), "{id}");
        assert_eq!(entry["exit_code"], exit, "{id}");
        assert_eq!(entry["command"], "receipt", "{id}");
        assert_eq!(
            status_file(id, "expected/exit_code").as_slice(),
            format!("{exit}\n").as_bytes(),
            "{id}"
        );

        let options = status_json(id, "input/options.json");
        let mut verify = VerifyOptions::new(options["now"].as_u64().expect("now"));
        verify.accept_suspended = options["accept_suspended"].as_bool().unwrap_or(false);
        verify.require_status = options["require_status"].as_bool().unwrap_or(false);
        verify.status_max_age = options["status_max_age"].as_u64();
        verify.historical = options["historical"].as_bool().unwrap_or(false);
        let pin: [u8; 32] =
            base64_decode(String::from_utf8_lossy(status_file(id, "input/pin")).trim())
                .try_into()
                .expect("a 32-byte pin");
        let bundle = TrustBundle::from_anchor(status_file(id, "input/trust.json"), &pin)
            .expect("the pinned bundle");
        let list = generated()
            .files()
            .get(&format!("TV-S/{id}/input/status-list.json"))
            .or_else(|| {
                generated()
                    .files()
                    .get(&format!("TV-S/{id}/input/status-list.jwt"))
            })
            .expect("a status list token");
        let mut inputs = Inputs::new(&bundle);
        inputs.status_list_token = Some(list);
        let report = verify_receipt(status_file(id, "input/receipt.json"), &inputs, &verify);
        assert_eq!(
            report.to_json().as_bytes(),
            status_file(id, "expected/report.json").as_slice(),
            "{id}: the frozen report is the report of the verifier"
        );
        assert_eq!(report.exit_code(), exit, "{id}");

        let frozen = status_json(id, "expected/report.json");
        assert_eq!(frozen["result"], result, "{id}");
        let checks = frozen["checks"].as_array().expect("checks");
        let failed = checks.iter().find(|check| check["status"] == "fail");
        assert_eq!(
            failed.map(|check| check["code"].clone()),
            code.map(Value::from),
            "{id}: the first failing check"
        );
        let warned: Vec<&str> = checks
            .iter()
            .filter(|check| check["status"] == "warn")
            .filter_map(|check| check["code"].as_str())
            .collect();
        assert_eq!(warned, warnings, "{id}: the warnings");
    }
}

#[test]
fn the_readmes_of_the_corpus_describe_the_status_vectors() {
    let files = generated().files();
    let text = |path: &str| String::from_utf8_lossy(&files[path]).into_owned();
    let top = text("README.md");
    assert!(top.contains("TV-S"), "README.md names TV-S");
    assert!(top.contains("S-001 to S-026"), "README.md");
    assert!(
        top.contains("vectors/TV-S"),
        "the regeneration steps replace TV-S"
    );
    assert!(OWNED.contains(&"TV-S"));
    let family = text("TV-S/README.md");
    for needle in [
        "input/status-list.json",
        "input/status-list.jwt",
        "accept_suspended",
        "status_max_age",
        "require_status",
        "262,144",
        "miniz_oxide",
        "byte for byte",
        "inflate",
        "as_of",
        "status/es256",
    ] {
        assert!(family.contains(needle), "TV-S/README.md: {needle}");
    }
    for id in 1..=26 {
        let readme = text(&format!("TV-S/S-{id:03}/README.md"));
        assert!(readme.starts_with(&format!("# S-{id:03}: ")), "S-{id:03}");
        assert!(readme.contains("status-list"), "S-{id:03} names its list");
    }
}

#[test]
fn the_readme_of_each_status_vector_states_the_outcome_of_the_manifest() {
    for entry in manifest()["vectors"].as_array().expect("an array") {
        if entry["suite"] != "TV-S" {
            continue;
        }
        let id = entry["id"].as_str().expect("an id");
        let readme = String::from_utf8_lossy(status_file(id, "README.md")).into_owned();
        let exit = entry["exit_code"].as_u64().expect("an exit code");
        let outcome = match (entry["result"].as_str(), entry["code"].as_str()) {
            (Some("invalid"), Some(code)) => format!(
                "The receipt is `invalid` with `{code}` as its first fatal check, and the exit code is {exit}."
            ),
            (Some("indeterminate"), None) => format!(
                "The receipt is `indeterminate` with the warning `W_STATUS_STALE` and no fatal check, and the exit code is {exit}."
            ),
            (Some("valid"), None) => {
                let warnings: Vec<&str> = entry["warnings"]
                    .as_array()
                    .expect("warnings")
                    .iter()
                    .filter_map(Value::as_str)
                    .collect();
                if warnings.is_empty() {
                    format!(
                        "The receipt is `valid` with no warning of its own, and the exit code is {exit}."
                    )
                } else {
                    format!(
                        "The receipt is `valid` with the warning `{}`, and the exit code is {exit}.",
                        warnings.join("`, `")
                    )
                }
            }
            other => panic!("{id}: {other:?}"),
        };
        assert!(readme.contains(&outcome), "{id}: {outcome}");
    }
}

#[test]
fn the_readme_of_each_status_vector_names_its_list_and_the_options_it_sets() {
    for id in STATUS_IDS {
        let readme = String::from_utf8_lossy(status_file(id, "README.md")).into_owned();
        let compact = generated()
            .files()
            .contains_key(&format!("TV-S/{id}/input/status-list.jwt"));
        let named = if compact {
            "`input/status-list.jwt` is the status list token that covers the receipt, as a compact JWT."
        } else {
            "`input/status-list.json` is the status list token that covers the receipt, in the JWS General form."
        };
        assert!(readme.contains(named), "{id}: {named}");
        assert!(!readme.contains("previous receipt"), "{id}");
        let options = status_json(id, "input/options.json");
        for (key, sentence) in [
            ("accept_suspended", "`accept_suspended` is set"),
            ("require_status", "`require_status` is set"),
            ("status_max_age", "`status_max_age` is"),
        ] {
            assert_eq!(
                readme.contains(sentence),
                options.get(key).is_some(),
                "{id}: the README says {key} exactly when options.json sets it"
            );
        }
    }
}

fn bundle_claims(id: &str) -> Value {
    let object = status_json(id, "input/trust.json");
    serde_json::from_slice(&base64_decode(
        object["payload"].as_str().expect("a payload"),
    ))
    .expect("the claims of the trust bundle")
}

fn published_kid(label: &str) -> String {
    let seeds: Value = serde_json::from_slice(&generated().files()["keys/seeds.json"])
        .expect("the seeds are JSON");
    seeds["keys"]
        .as_array()
        .expect("an array")
        .iter()
        .find(|key| key["label"] == label)
        .unwrap_or_else(|| panic!("{label} is published"))["kid"]
        .as_str()
        .expect("a kid")
        .to_owned()
}

fn bits_changed(left: &str, right: &str) -> u32 {
    let (left, right) = (base64_decode(left), base64_decode(right));
    assert_eq!(left.len(), right.len());
    left.iter()
        .zip(&right)
        .map(|(a, b)| (a ^ b).count_ones())
        .sum()
}

#[test]
fn s_011_and_s_012_are_s_001_with_one_bit_of_one_signature_changed() {
    let base = signatures_of("S-001");
    for (id, changed) in [("S-011", 0), ("S-012", 1)] {
        assert_eq!(status_claims(id), status_claims("S-001"), "{id}");
        assert_eq!(
            status_json(id, "input/status-list.json")["payload"],
            status_json("S-001", "input/status-list.json")["payload"],
            "{id}: the same payload text"
        );
        let own = signatures_of(id);
        for index in 0..2 {
            assert_eq!(
                own[index].0, base[index].0,
                "{id}: protected header {index}"
            );
            if index == changed {
                assert_eq!(bits_changed(&own[index].1, &base[index].1), 1, "{id}");
            } else {
                assert_eq!(own[index].1, base[index].1, "{id}: signature {index}");
            }
        }
    }
}

#[test]
fn s_013_is_s_001_signed_by_the_keys_of_the_issuer_of_receipts_that_the_bundle_does_not_list_as_status_keys()
 {
    let (es, ml) = (
        published_kid("issuer/es256"),
        published_kid("issuer/ml-dsa-65"),
    );
    let claims = status_claims("S-013");
    assert_eq!(
        claims_without(&claims, &["sig_policy"]),
        claims_without(&status_claims("S-001"), &["sig_policy"])
    );
    assert_eq!(
        claims["sig_policy"]["signers"],
        serde_json::json!([{"alg": "ES256", "kid": es}, {"alg": "ML-DSA-65", "kid": ml}])
    );
    for (index, kid) in [es.as_str(), ml.as_str()].into_iter().enumerate() {
        let protected: Value =
            serde_json::from_slice(&base64_decode(&signatures_of("S-013")[index].0))
                .expect("a header");
        assert_eq!(protected["kid"], kid);
        assert_eq!(protected["typ"], "statuslist+jwt");
    }
    let bundle = bundle_claims("S-013");
    let kids = |section: &Value| -> Vec<String> {
        section["keys"]
            .as_array()
            .expect("keys")
            .iter()
            .map(|key| key["kid"].as_str().expect("a kid").to_owned())
            .collect()
    };
    let issuer = kids(&bundle["issuers"][0]);
    let status = kids(&bundle["status_list_issuers"][0]);
    for kid in [&es, &ml] {
        assert!(
            issuer.contains(kid),
            "the bundle lists the key of the issuer"
        );
        assert!(!status.contains(kid), "and not as a status key");
    }
    assert_eq!(
        bundle,
        bundle_claims("S-001"),
        "the bundle is the common one"
    );
}

#[test]
fn s_014_differs_from_the_common_bundle_in_the_revoked_at_of_the_status_es256_key_and_nothing_else()
{
    assert_eq!(
        status_file("S-014", "input/status-list.json"),
        status_file("S-001", "input/status-list.json")
    );
    assert_ne!(
        status_file("S-014", "input/pin"),
        status_file("S-001", "input/pin")
    );
    let mut revoked = bundle_claims("S-014");
    let revoked_at = revoked["status_list_issuers"][0]["keys"][0]["revoked_at"]
        .as_u64()
        .expect("a revoked_at");
    let now = status_json("S-014", "input/options.json")["now"]
        .as_u64()
        .expect("now");
    assert_eq!(revoked_at, 1_793_542_200);
    assert!(revoked_at > LIST_IAT + 300, "after the iat of the list");
    assert!(revoked_at + 300 < now, "and before the clock");
    assert_eq!(
        revoked["status_list_issuers"][0]["keys"][0]["kid"],
        published_kid("status/es256")
    );
    revoked["status_list_issuers"][0]["keys"][0]["revoked_at"] = Value::Null;
    assert_eq!(revoked, bundle_claims("S-001"));
}

#[test]
fn s_015_to_s_019_and_s_022_s_023_reuse_the_token_of_their_base_and_change_the_option_or_the_clock_they_name()
 {
    let token = |id: &str| status_file(id, "input/status-list.json").clone();
    for (id, base) in [
        ("S-015", "S-002"),
        ("S-016", "S-005"),
        ("S-018", "S-001"),
        ("S-019", "S-002"),
        ("S-022", "S-001"),
        ("S-023", "S-001"),
    ] {
        assert_eq!(token(id), token(base), "{id} carries the token of {base}");
        for name in ["input/receipt.json", "input/trust.json", "input/pin"] {
            assert_eq!(
                status_file(id, name),
                status_file(base, name),
                "{id}/{name}"
            );
        }
    }
    let options = |id: &str| status_json(id, "input/options.json");
    for (id, base, key, value) in [
        ("S-015", "S-002", "accept_suspended", Value::Bool(true)),
        ("S-016", "S-005", "accept_suspended", Value::Bool(true)),
        ("S-018", "S-001", "status_max_age", Value::from(900)),
        ("S-019", "S-002", "now", Value::from(LIST_EXP + LIST_TTL)),
        ("S-022", "S-001", "historical", Value::Bool(true)),
        ("S-023", "S-001", "now", Value::from(LIST_IAT - 600)),
    ] {
        let mut expected = options(base);
        expected[key] = value;
        if id == "S-022" {
            expected["now"] = (LIST_EXP + LIST_TTL).into();
        }
        assert_eq!(options(id), expected, "{id}");
    }
}

#[test]
fn s_017_is_the_es256_half_of_s_001_written_as_a_compact_token_that_still_declares_its_policy() {
    let (general, parts) = token_parts("S-017");
    assert!(general.is_none());
    let base = signatures_of("S-001");
    let payload = status_json("S-001", "input/status-list.json")["payload"]
        .as_str()
        .expect("a payload")
        .to_owned();
    assert_eq!(parts, vec![base[0].0.clone(), payload, base[0].1.clone()]);
    assert!(status_claims("S-017").get("sig_policy").is_some());
    assert_eq!(status_claims("S-017"), status_claims("S-001"));
}

#[test]
fn s_020_s_021_differ_from_s_001_in_the_list_and_the_dates_they_name() {
    let base = status_claims("S-001");
    let short = status_claims("S-020");
    assert_eq!(
        claims_without(&short, &["status_list.lst"]),
        claims_without(&base, &["status_list.lst"])
    );
    assert_eq!(inflated(&short).len(), SHORT_ENTRIES / 4);
    let older = status_claims("S-021");
    assert_eq!(
        claims_without(&older, &["iat", "exp", "status_list.lst"]),
        claims_without(&base, &["iat", "exp", "status_list.lst"])
    );
    assert_eq!(older["iat"], RECEIPT_IAT - 1_800);
    assert_eq!(older["exp"].as_u64(), Some(RECEIPT_IAT - 1_800 + 86_400));
}

#[test]
fn the_readme_of_tv_s_says_which_vector_catches_which_defect() {
    let readme = String::from_utf8_lossy(&generated().files()["TV-S/README.md"]).into_owned();
    for (defect, vectors) in [
        (
            "does not verify the ES256 signature of the token",
            "S-011, S-014, S-025, S-026",
        ),
        (
            "does not verify the ML-DSA-65 signature of the token",
            "S-012",
        ),
        (
            "takes a key that the bundle lists for another role, such as the issuer of receipts, for a status key",
            "S-013",
        ),
        (
            "takes a status key from any entry of `status_list_issuers`, and not from the one whose `uri_prefix` covers `sub`",
            "S-024",
        ),
        (
            "asks whether a status key is valid now, or not at all, and not at the `iat` of the list",
            "S-025",
        ),
        (
            "selects the key of a signature by its algorithm and not by its `kid`",
            "S-026",
        ),
        ("accepts a key that has a `revoked_at`", "S-014"),
        ("lets `accept_suspended` accept an INVALID entry", "S-015"),
        ("lets `accept_suspended` accept a CONSUMED entry", "S-016"),
        (
            "accepts the ES256 half of a dual token as a compact token",
            "S-017",
        ),
        (
            "ignores `status_max_age`, or lets the `ttl` rule over it",
            "S-018",
        ),
        (
            "takes an expired list that reads INVALID for no information",
            "S-019",
        ),
        ("reads an index beyond the list as VALID", "S-020"),
        (
            "reads the entry of a list issued before the receipt",
            "S-021",
        ),
        ("does not read an expired list in historical mode", "S-022"),
        ("accepts a list issued after the clock", "S-023"),
    ] {
        let row = readme
            .lines()
            .find(|line| line.starts_with("| ") && line.contains(defect))
            .unwrap_or_else(|| panic!("a row for `{defect}`"));
        assert!(row.ends_with(&format!("| {vectors} |")), "{row}");
    }
    assert!(readme.contains("| A verifier that | Fails |"));
}

#[test]
fn the_readme_of_tv_s_claims_only_what_its_table_shows() {
    let readme = String::from_utf8_lossy(&generated().files()["TV-S/README.md"]).into_owned();
    assert!(readme.contains("each defect in this table is caught by the vector beside it"));
    assert!(!readme.contains("each defect that a verifier can have is caught"));
    assert!(!readme.contains("or of anyone else"));
    assert!(readme.contains("S-001 to S-026") || readme.contains("S-011 to S-026"));
}

#[test]
fn the_readme_of_tv_s_names_the_three_vectors_with_a_bundle_of_their_own() {
    let files = generated();
    let readme = String::from_utf8_lossy(&files.files()["TV-S/README.md"]).into_owned();
    for needle in [
        "against the same trust bundle, except in three vectors that have a bundle of their own: S-014, whose bundle differs from the common one only in a `revoked_at`, S-024, whose bundle adds a second `status_list_issuers` entry, and S-025, whose bundle moves the `nbf` of `status/es256`",
        "S-024 is signed by the keys of that second entry",
    ] {
        assert!(readme.contains(needle), "TV-S/README.md: {needle}");
    }
    assert!(!readme.contains("S-014 excepted"), "TV-S/README.md");
    let s_026 = String::from_utf8_lossy(&files.files()["TV-S/S-026/README.md"]).into_owned();
    assert!(
        s_026.contains(
            "the second signature is the ML-DSA-65 signature of this token by `status/ml-dsa-65`"
        ),
        "{s_026}"
    );
    assert!(
        !s_026.contains("ML-DSA-65 signature of S-001"),
        "the payload differs from S-001, so the bytes do: {s_026}"
    );
}

#[test]
fn s_024_adds_a_second_status_issuer_to_the_bundle_and_is_signed_by_its_keys() {
    let (es, ml) = (
        published_kid("status/mandates/es256"),
        published_kid("status/mandates/ml-dsa-65"),
    );
    let claims = status_claims("S-024");
    assert_eq!(
        claims_without(&claims, &["sig_policy"]),
        claims_without(&status_claims("S-001"), &["sig_policy"])
    );
    assert_eq!(
        claims["sig_policy"]["signers"],
        serde_json::json!([{"alg": "ES256", "kid": es}, {"alg": "ML-DSA-65", "kid": ml}])
    );
    for (index, kid) in [es.as_str(), ml.as_str()].into_iter().enumerate() {
        let protected: Value =
            serde_json::from_slice(&base64_decode(&signatures_of("S-024")[index].0))
                .expect("a header");
        assert_eq!(protected["kid"], kid);
    }
    let mut bundle = bundle_claims("S-024");
    let entries = bundle["status_list_issuers"]
        .as_array_mut()
        .expect("entries");
    assert_eq!(entries.len(), 2);
    let second = entries.pop().expect("a second entry");
    assert_eq!(second["uri_prefix"], "https://status.glemo.io/mandates/");
    assert_ne!(second["iss"], entries[0]["iss"]);
    let kids: Vec<&str> = second["keys"]
        .as_array()
        .expect("keys")
        .iter()
        .map(|key| key["kid"].as_str().expect("a kid"))
        .collect();
    assert_eq!(kids, [es.as_str(), ml.as_str()]);
    let uri = status_claims("S-024")["sub"]
        .as_str()
        .expect("a sub")
        .to_owned();
    assert!(uri.starts_with(entries[0]["uri_prefix"].as_str().expect("a prefix")));
    assert!(!uri.starts_with("https://status.glemo.io/mandates/"));
    assert_eq!(
        bundle,
        bundle_claims("S-001"),
        "the bundle differs only in the added entry"
    );
}

#[test]
fn s_025_differs_from_the_common_bundle_in_the_nbf_of_the_status_es256_key_and_nothing_else() {
    assert_eq!(
        status_file("S-025", "input/status-list.json"),
        status_file("S-001", "input/status-list.json")
    );
    let mut late = bundle_claims("S-025");
    let key = &mut late["status_list_issuers"][0]["keys"][0];
    assert_eq!(key["kid"], published_kid("status/es256"));
    assert!(key["revoked_at"].is_null());
    let nbf = key["nbf"].as_u64().expect("an nbf");
    let now = status_json("S-025", "input/options.json")["now"]
        .as_u64()
        .expect("now");
    assert!(
        nbf > LIST_IAT + 300,
        "the key starts after the iat of the list"
    );
    assert!(nbf + 300 < now, "and before the clock, so it is valid now");
    key["nbf"] = bundle_claims("S-001")["status_list_issuers"][0]["keys"][0]["nbf"].clone();
    assert_eq!(late, bundle_claims("S-001"));
}

#[test]
fn s_026_is_a_real_es256_signature_by_the_status_key_under_the_kid_of_the_ml_dsa_key() {
    use p256::ecdsa::signature::Verifier as _;
    let ml = published_kid("status/ml-dsa-65");
    let claims = status_claims("S-026");
    assert_eq!(
        claims_without(&claims, &["sig_policy"]),
        claims_without(&status_claims("S-001"), &["sig_policy"])
    );
    assert_eq!(
        claims["sig_policy"]["signers"],
        serde_json::json!([{"alg": "ES256", "kid": ml}, {"alg": "ML-DSA-65", "kid": ml}])
    );
    let own = signatures_of("S-026");
    let protected: Value = serde_json::from_slice(&base64_decode(&own[0].0)).expect("a header");
    assert_eq!(protected["alg"], "ES256");
    assert_eq!(protected["kid"], ml);
    let payload = status_json("S-026", "input/status-list.json")["payload"]
        .as_str()
        .expect("a payload")
        .to_owned();
    let seeds: Value =
        serde_json::from_slice(&generated().files()["keys/seeds.json"]).expect("JSON");
    let key = seeds["keys"]
        .as_array()
        .expect("keys")
        .iter()
        .find(|key| key["label"] == "status/es256")
        .expect("the status key is published");
    let mut point = vec![4_u8];
    point.extend(base64_decode(key["jwk"]["x"].as_str().expect("x")));
    point.extend(base64_decode(key["jwk"]["y"].as_str().expect("y")));
    let verifying = p256::ecdsa::VerifyingKey::from_sec1_bytes(&point).expect("a P-256 key");
    let signature =
        p256::ecdsa::Signature::from_slice(&base64_decode(&own[0].1)).expect("64 bytes");
    verifying
        .verify(format!("{}.{payload}", own[0].0).as_bytes(), &signature)
        .expect("the ES256 signature verifies under the status ES256 key");
    assert_eq!(
        own[1].0,
        signatures_of("S-001")[1].0,
        "the second header is S-001's"
    );
}
