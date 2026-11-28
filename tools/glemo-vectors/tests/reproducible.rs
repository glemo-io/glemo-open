//! The emitter writes the same bytes every time, from published seeds, only into a directory it creates, and the
//! manifest lists every vector directory.

#![allow(
    clippy::integer_division_remainder_used,
    clippy::std_instead_of_alloc,
    clippy::std_instead_of_core
)]

use glemo_vectors::{Corpus, Difference, OWNED, corpus, dir_tree_hash};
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
    assert_eq!(before, tree(base), "the library wrote nothing");

    let output = emitter([OsStr::new("generate"), OsStr::new("--out"), out.as_os_str()]);
    assert_eq!(output.status.code(), Some(2), "the command fails with 2");
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.contains(&out.display().to_string()),
        "the command names the path: {stderr}"
    );
    assert!(stderr.contains("exists"), "the command says why: {stderr}");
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
        let report = generated()
            .files()
            .get(&format!("TV-R/{id}/expected/report.json"))
            .unwrap_or_else(|| panic!("{id}: the report is frozen with the verifier"));
        let parsed: Value = serde_json::from_slice(report).expect("the report is JSON");
        assert_eq!(parsed["result"], entry["result"], "{id}");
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

#[test]
fn the_holder_bound_fixtures_are_one_receipt_with_and_without_the_audience_flag() {
    let files = generated().files();
    let file = |name: &str| -> &Vec<u8> {
        files
            .get(name)
            .unwrap_or_else(|| panic!("{name} is generated"))
    };
    let (bound, audience) = (
        "fixtures/holder-bound-receipt-without-key-binding",
        "fixtures/holder-bound-receipt-as-audience",
    );
    for name in [
        "README.md",
        "input/receipt.json",
        "input/trust.json",
        "input/pin",
        "input/options.json",
        "expected/report.json",
        "expected/exit_code",
    ] {
        file(&format!("{bound}/{name}"));
        file(&format!("{audience}/{name}"));
    }
    for name in ["input/receipt.json", "input/trust.json", "input/pin"] {
        assert_eq!(
            file(&format!("{bound}/{name}")),
            file(&format!("{audience}/{name}")),
            "{name}"
        );
    }
    assert_eq!(file(&format!("{bound}/expected/exit_code")), b"1\n");
    assert_eq!(file(&format!("{audience}/expected/exit_code")), b"0\n");
    let options = |dir: &str| -> Value {
        serde_json::from_slice(file(&format!("{dir}/input/options.json"))).expect("options")
    };
    assert!(options(bound).get("i_am_audience").is_none());
    assert_eq!(options(audience)["i_am_audience"], true);
    let result = |dir: &str| -> Value {
        serde_json::from_slice::<Value>(file(&format!("{dir}/expected/report.json")))
            .expect("report")["result"]
            .clone()
    };
    assert_eq!(result(bound), "invalid");
    assert_eq!(result(audience), "valid");
    for name in [
        "TV-R/R-001/input/options.json",
        "TV-R/R-004/input/options.json",
    ] {
        let options: Value = serde_json::from_slice(file(name)).expect("options");
        assert!(
            options.get("i_am_audience").is_none(),
            "{name} keeps its bytes"
        );
    }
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
    assert!(checked >= 7, "every fixture was checked: {checked}");
}
