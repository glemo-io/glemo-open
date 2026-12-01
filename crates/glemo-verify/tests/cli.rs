//! The command line of `glemo-verify`, exercised through the real binary (profile sections 3.8, 6.4 and 6.5).
//!
//! Every test starts the program that Cargo built, with files on disk, and reads its exit status and its output. The
//! expectations are the exit codes of profile section 6.4 and the frozen files of the conformance vectors in
//! `vectors`; the reports are compared with what the verification core returns for the same inputs.

#![allow(clippy::integer_division_remainder_used)]

use glemo_formats::{Code, base64url};
use glemo_verify_core::trust::TrustBundle;
use glemo_verify_core::{
    CheckStatus, Disclosure, Inputs, Report, Result3, SmtProof, VerifyOptions, verify_receipt,
    verify_status_list_token,
};
use serde_json::Value;
use std::ffi::{OsStr, OsString};
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};
use std::time::{SystemTime, UNIX_EPOCH};

const MAX_INPUT_BYTES: u64 = 16 * 1024 * 1024;

fn binary() -> Command {
    Command::new(env!("CARGO_BIN_EXE_glemo-verify"))
}

fn run<I, S>(args: I) -> Output
where
    I: IntoIterator<Item = S>,
    S: AsRef<OsStr>,
{
    binary().args(args).output().expect("the binary starts")
}

fn code(output: &Output) -> i32 {
    output.status.code().expect("the process exited by itself")
}

fn stdout(output: &Output) -> String {
    String::from_utf8(output.stdout.clone()).expect("UTF-8 on stdout")
}

fn stderr(output: &Output) -> String {
    String::from_utf8_lossy(&output.stderr).into_owned()
}

fn vectors() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../vectors")
}

fn scratch(name: &str) -> PathBuf {
    let dir = PathBuf::from(env!("CARGO_TARGET_TMPDIR"))
        .join("cli")
        .join(name);
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).expect("a scratch directory");
    dir
}

fn text(path: &Path) -> String {
    fs::read_to_string(path).unwrap_or_else(|_| panic!("{} is readable", path.display()))
}

fn vector_dirs(suite: &str) -> Vec<PathBuf> {
    let mut dirs: Vec<PathBuf> = fs::read_dir(vectors().join(suite))
        .expect("the suite exists")
        .map(|entry| entry.expect("an entry").path())
        .filter(|path| path.is_dir())
        .collect();
    dirs.sort();
    dirs
}

struct Case {
    dir: PathBuf,
    now: u64,
    skew: u32,
    historical: bool,
    strict_revocation: bool,
    i_am_audience: bool,
    expected_aud: Option<String>,
    expected_nonce: Option<String>,
    require_status: bool,
    accept_suspended: bool,
    status_max_age: Option<u64>,
}

impl Case {
    fn new(dir: PathBuf) -> Self {
        let options: Value =
            serde_json::from_slice(&fs::read(dir.join("input/options.json")).expect("options"))
                .expect("options.json is JSON");
        Self {
            now: options["now"].as_u64().expect("now"),
            skew: u32::try_from(options["max_skew"].as_u64().unwrap_or(300)).expect("a skew"),
            historical: options["historical"].as_bool().expect("historical"),
            strict_revocation: options["strict_revocation"].as_bool().unwrap_or(false),
            i_am_audience: options["i_am_audience"].as_bool().unwrap_or(false),
            expected_aud: options["expected_aud"].as_str().map(str::to_owned),
            expected_nonce: options["expected_nonce"].as_str().map(str::to_owned),
            require_status: options["require_status"].as_bool().unwrap_or(false),
            accept_suspended: options["accept_suspended"].as_bool().unwrap_or(false),
            status_max_age: options["status_max_age"].as_u64(),
            dir,
        }
    }

    fn vector(id: &str) -> Self {
        Self::new(vectors().join("TV-R").join(id))
    }

    fn presentation(id: &str) -> Self {
        Self::new(vectors().join("TV-P").join(id))
    }

    fn status(id: &str) -> Self {
        Self::new(vectors().join("TV-S").join(id))
    }

    fn input(&self, name: &str) -> PathBuf {
        self.dir.join("input").join(name)
    }

    fn status_list(&self) -> Option<PathBuf> {
        ["status-list.json", "status-list.jwt"]
            .iter()
            .map(|name| self.input(name))
            .find(|path| path.exists())
    }

    fn pin(&self) -> String {
        text(&self.input("pin")).trim().to_owned()
    }

    fn args(&self) -> Vec<OsString> {
        let mut args: Vec<OsString> = vec![
            "receipt".into(),
            self.input("receipt.json").into(),
            "--trust".into(),
            self.input("trust.json").into(),
            "--trust-pin".into(),
            self.pin().into(),
            "--now".into(),
            self.now.to_string().into(),
            "--skew".into(),
            self.skew.to_string().into(),
        ];
        if self.historical {
            args.push("--historical".into());
        }
        if self.strict_revocation {
            args.push("--strict-revocation".into());
        }
        if self.i_am_audience {
            args.push("--i-am-audience".into());
        }
        if self.input("prev.json").exists() {
            args.push("--prev".into());
            args.push(self.input("prev.json").into());
        }
        if let Some(list) = self.status_list() {
            args.push("--status-list".into());
            args.push(list.into());
        }
        if self.require_status {
            args.push("--require-status".into());
        }
        if self.accept_suspended {
            args.push("--accept-suspended".into());
        }
        if let Some(age) = self.status_max_age {
            args.push("--status-max-age".into());
            args.push(age.to_string().into());
        }
        args
    }

    fn bundle(&self) -> TrustBundle {
        let pin: [u8; 32] = base64url::decode(&self.pin())
            .expect("a pin")
            .try_into()
            .expect("32 bytes");
        TrustBundle::from_anchor(&fs::read(self.input("trust.json")).expect("trust"), &pin)
            .expect("the pinned bundle")
    }

    fn options(&self) -> VerifyOptions {
        let mut options = VerifyOptions::new(self.now);
        options.max_skew = self.skew;
        options.historical = self.historical;
        options.strict_revocation = self.strict_revocation;
        options.i_am_audience = self.i_am_audience;
        options.expected_aud.clone_from(&self.expected_aud);
        options.expected_nonce.clone_from(&self.expected_nonce);
        options.require_status = self.require_status;
        options.accept_suspended = self.accept_suspended;
        options.status_max_age = self.status_max_age;
        options
    }

    fn core<'a>(
        &self,
        bundle: &'a TrustBundle,
        prev: Option<&'a [u8]>,
        edit: impl FnOnce(&mut Inputs<'a>, &mut VerifyOptions),
    ) -> Report {
        let mut inputs = Inputs::new(bundle);
        inputs.prev_receipt = prev;
        let mut options = self.options();
        edit(&mut inputs, &mut options);
        verify_receipt(
            &fs::read(self.input("receipt.json")).expect("receipt"),
            &inputs,
            &options,
        )
    }

    fn report(&self) -> Report {
        let bundle = self.bundle();
        let prev = fs::read(self.input("prev.json")).ok();
        let list = self
            .status_list()
            .map(|path| fs::read(path).expect("a status list token"));
        self.core(&bundle, prev.as_deref(), |inputs, _| {
            inputs.status_list_token = list.as_deref();
        })
    }
}

fn expected_exit(dir: &Path) -> i32 {
    text(&dir.join("expected/exit_code"))
        .trim()
        .parse()
        .expect("an exit code")
}

fn with(case: &Case, extra: &[&str]) -> Vec<OsString> {
    let mut args = case.args();
    args.extend(extra.iter().map(OsString::from));
    args
}

#[test]
fn exit_0_valid() {
    let case = Case::vector("R-001");
    let output = run(case.args());
    assert_eq!(code(&output), 0, "{}", stderr(&output));
    assert!(output.stderr.is_empty(), "{}", stderr(&output));
    let report: Value = serde_json::from_str(&stdout(&output)).expect("a JSON report");
    assert_eq!(report["result"], "valid");
}

#[test]
fn exit_1_invalid() {
    let case = Case::vector("R-004");
    let output = run(case.args());
    assert_eq!(code(&output), 1, "{}", stderr(&output));
    assert!(output.stderr.is_empty(), "{}", stderr(&output));
    let report: Value = serde_json::from_str(&stdout(&output)).expect("a JSON report");
    assert_eq!(report["result"], "invalid");
}

#[test]
fn exit_2_indeterminate() {
    let case = Case::vector("R-001");
    let output = run(with(&case, &["--require-status"]));
    assert_eq!(code(&output), 2, "{}", stderr(&output));
    let report: Value = serde_json::from_str(&stdout(&output)).expect("a JSON report");
    assert_eq!(report["result"], "indeterminate");
}

#[test]
fn exit_3_unreadable_input() {
    let case = Case::vector("R-001");
    let dir = scratch("unreadable");
    let mut args = case.args();
    args[1] = dir.join("missing.json").into();
    let output = run(&args);
    assert_eq!(code(&output), 3, "{}", stderr(&output));
    assert!(output.stdout.is_empty());
    assert!(
        stderr(&output).contains("missing.json"),
        "{}",
        stderr(&output)
    );

    let mut args = case.args();
    args[3] = dir.join("missing-trust.json").into();
    let output = run(&args);
    assert_eq!(code(&output), 3, "{}", stderr(&output));

    let output = run(with(
        &case,
        &["--prev", &dir.join("missing-prev.json").to_string_lossy()],
    ));
    assert_eq!(code(&output), 3, "{}", stderr(&output));
}

#[test]
fn exit_4_bad_trust_bundle() {
    let case = Case::vector("R-001");
    let dir = scratch("bad-trust");

    let mut args = case.args();
    args[5] = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA".into();
    let output = run(&args);
    assert_eq!(
        code(&output),
        4,
        "a pin that is not the bundle: {}",
        stderr(&output)
    );
    assert!(output.stdout.is_empty());
    assert!(
        stderr(&output).contains("E_KEY_UNKNOWN"),
        "{}",
        stderr(&output)
    );

    let garbage = dir.join("garbage.json");
    fs::write(&garbage, "this is not a trust bundle").expect("write");
    let mut args = case.args();
    args[3] = garbage.into();
    assert_eq!(code(&run(&args)), 3, "a file that is not JSON");
    let output = run(&args);
    assert!(output.stdout.is_empty());
    assert!(stderr(&output).contains("JSON"), "{}", stderr(&output));

    let not_a_bundle = dir.join("not-a-bundle.json");
    fs::write(&not_a_bundle, "{\"payload\": 1}").expect("write");
    let mut args = case.args();
    args[3] = not_a_bundle.into();
    assert_eq!(code(&run(&args)), 4, "JSON that is not a bundle");

    let mut args = case.args();
    args[7] = "1900000000".into();
    let output = run(&args);
    assert_eq!(code(&output), 4, "an expired bundle in operational mode");
    let report: Value = serde_json::from_str(&stdout(&output)).expect("a JSON report");
    assert_eq!(report["result"], "invalid");
    let trust = report["checks"]
        .as_array()
        .expect("checks")
        .iter()
        .find(|check| check["id"] == "trust_bundle")
        .expect("the trust bundle check");
    assert_eq!(trust["code"], "E_TIME_EXP");
}

#[test]
fn a_trust_bundle_without_a_pin_is_a_trust_error_that_says_why() {
    let case = Case::vector("R-001");
    let mut args = case.args();
    args.drain(4..6);
    let output = run(&args);
    assert_eq!(code(&output), 4, "{}", stderr(&output));
    assert!(output.stdout.is_empty());
    let message = stderr(&output);
    assert!(message.contains("--trust-pin"), "{message}");
    assert!(message.contains("pin"), "{message}");
}

#[test]
fn exit_64_usage() {
    let case = Case::vector("R-001");
    let missing = "/nonexistent/receipt.json";
    let cases: Vec<(&str, Vec<OsString>)> = vec![
        ("no arguments", vec![]),
        ("an unknown command", vec!["verify".into()]),
        ("a command without its file", vec!["receipt".into()]),
        (
            "receipt without a trust bundle",
            vec!["receipt".into(), missing.into()],
        ),
        ("jcs without a file", vec!["jcs".into()]),
        ("trust without a subcommand", vec!["trust".into()]),
        ("vectors without a subcommand", vec!["vectors".into()]),
        ("an unknown flag", with(&case, &["--bogus"])),
        ("a flag without its value", with(&case, &["--prev"])),
        (
            "a clock that is not a number",
            with(&case, &["--now", "yesterday"]),
        ),
        ("a negative skew", with(&case, &["--skew", "-1"])),
        ("a pin that is not a hash", {
            let mut args = case.args();
            args[5] = "not-a-pin".into();
            args
        }),
        ("an unknown format", with(&case, &["--format", "xml"])),
        (
            "the sarif format, which this version does not have",
            with(&case, &["--format", "sarif"]),
        ),
        ("--online", with(&case, &["--online"])),
        (
            "--online with a receipt that does not exist",
            vec![
                "receipt".into(),
                missing.into(),
                "--trust".into(),
                missing.into(),
                "--online".into(),
            ],
        ),
        (
            "a key-binding JWT without --aud and --nonce",
            with(&case, &["--kb-jwt", missing]),
        ),
        ("--aud without --nonce", with(&case, &["--aud", "x"])),
        ("--nonce without --aud", with(&case, &["--nonce", "y"])),
        (
            "a key-binding JWT without --nonce",
            with(&case, &["--kb-jwt", missing, "--aud", "x"]),
        ),
        (
            "a key-binding JWT without --aud",
            with(&case, &["--kb-jwt", missing, "--nonce", "y"]),
        ),
        (
            "--reexecute without an engine and a policy",
            with(&case, &["--reexecute"]),
        ),
        (
            "--engine without --reexecute",
            with(&case, &["--engine", missing, "--policy", missing]),
        ),
        (
            "an unknown vectors flag",
            vec!["vectors".into(), "run".into(), "--bogus".into()],
        ),
        (
            "trust update without --against",
            vec!["trust".into(), "update".into(), missing.into()],
        ),
    ];
    for (what, args) in cases {
        let output = run(&args);
        assert_eq!(code(&output), 64, "{what}: {}", stderr(&output));
        assert!(output.stdout.is_empty(), "{what}: nothing on stdout");
        assert!(!stderr(&output).is_empty(), "{what}: a message on stderr");
    }
}

#[test]
fn online_and_sarif_say_that_they_are_not_available() {
    let case = Case::vector("R-001");
    let output = run(with(&case, &["--online"]));
    assert!(stderr(&output).contains("--online"), "{}", stderr(&output));
    assert!(
        stderr(&output).contains("not available"),
        "{}",
        stderr(&output)
    );
    let output = run(with(&case, &["--format", "sarif"]));
    assert!(stderr(&output).contains("sarif"), "{}", stderr(&output));
    assert!(
        stderr(&output).contains("not available"),
        "{}",
        stderr(&output)
    );
}

#[test]
fn no_other_exit_code_is_ever_used() {
    let allowed = [0, 1, 2, 3, 4, 64];
    for dir in vector_dirs("TV-R") {
        let output = run(Case::new(dir.clone()).args());
        assert!(allowed.contains(&code(&output)), "{}", dir.display());
    }
    for dir in vector_dirs("TV-S") {
        let case = Case::new(dir.clone());
        assert!(
            allowed.contains(&code(&run(case.args()))),
            "{}",
            dir.display()
        );
        for idx in [None, Some(RECEIPT_IDX), Some(u64::MAX)] {
            assert!(
                allowed.contains(&code(&run(status_args(&case, idx)))),
                "{} {idx:?}",
                dir.display()
            );
        }
    }
    for args in [
        vec!["--version"],
        vec!["--help"],
        vec!["receipt", "--help"],
        vec!["status", "--help"],
        vec!["status"],
        vec!["trust", "show", "--help"],
        vec!["bogus"],
    ] {
        assert!(allowed.contains(&code(&run(&args))), "{args:?}");
    }
}

#[test]
fn every_receipt_vector_has_the_exit_code_it_expects_and_the_frozen_report() {
    let dirs = vector_dirs("TV-R");
    assert_eq!(dirs.len(), 45);
    for dir in dirs {
        let case = Case::new(dir.clone());
        let output = run(case.args());
        assert_eq!(
            code(&output),
            expected_exit(&dir),
            "{}: {}",
            dir.display(),
            stderr(&output)
        );
        assert_eq!(
            output.stdout,
            fs::read(dir.join("expected/report.json")).expect("a frozen report"),
            "{}",
            dir.display()
        );
    }
}

#[test]
fn the_fixtures_have_their_frozen_reports_and_exit_codes() {
    let dirs = vector_dirs("fixtures");
    assert_eq!(dirs.len(), 1);
    for dir in dirs {
        let output = run(Case::new(dir.clone()).args());
        if dir.join("expected/exit_code").exists() {
            assert_eq!(code(&output), expected_exit(&dir), "{}", dir.display());
        }
        assert_eq!(
            output.stdout,
            fs::read(dir.join("expected/report.json")).expect("a frozen report"),
            "{}",
            dir.display()
        );
    }
}

#[test]
fn json_output_equals_core_report() {
    let case = Case::vector("R-001");
    let output = run(case.args());
    assert_eq!(stdout(&output), case.report().to_json());

    let output = run(with(&case, &["--format", "json"]));
    assert_eq!(stdout(&output), case.report().to_json());

    let bundle = case.bundle();
    let required = case.core(&bundle, None, |_, options| options.require_status = true);
    let output = run(with(&case, &["--require-status"]));
    assert_eq!(stdout(&output), required.to_json());

    let output = run(with(&case, &["--require-inclusion", "--require-witnessed"]));
    let both = case.core(&bundle, None, |_, options| {
        options.require_inclusion = true;
        options.require_witnessed = true;
    });
    assert_eq!(stdout(&output), both.to_json());

    let case = Case::vector("R-036");
    assert!(case.input("prev.json").exists());
    let output = run(case.args());
    assert_eq!(stdout(&output), case.report().to_json());
}

#[test]
fn the_json_report_does_not_depend_on_the_working_directory_or_the_path_spelling() {
    let case = Case::vector("R-001");
    let direct = run(case.args());
    let dir = scratch("relative");
    for name in ["receipt.json", "trust.json"] {
        fs::copy(case.input(name), dir.join(name)).expect("copy");
    }
    let output = binary()
        .current_dir(&dir)
        .args([
            "receipt",
            "receipt.json",
            "--trust",
            "trust.json",
            "--trust-pin",
            &case.pin(),
            "--now",
            &case.now.to_string(),
        ])
        .output()
        .expect("the binary starts");
    assert_eq!(code(&output), 0, "{}", stderr(&output));
    assert_eq!(output.stdout, direct.stdout);
    assert_eq!(output.stdout, case.report().to_json().into_bytes());
}

#[test]
fn text_output_has_one_line_per_check_and_the_result() {
    for id in ["R-001", "R-004", "R-019"] {
        let case = Case::vector(id);
        let report = case.report();
        let output = run(with(&case, &["--format", "text"]));
        assert_eq!(code(&output), i32::from(report.exit_code()), "{id}");
        assert!(output.stderr.is_empty(), "{id}: {}", stderr(&output));
        let text = stdout(&output);
        assert!(text.ends_with('\n'), "{id}");
        let lines: Vec<&str> = text.lines().collect();
        assert_eq!(lines.len(), report.checks.len() + 1, "{id}: {text}");
        for (line, check) in lines.iter().zip(&report.checks) {
            let mut expected = format!("{} {}", check.status.as_str(), check.id);
            if let Some(code) = check.code {
                expected.push_str(&format!(" {code}"));
            }
            expected.push_str(&format!(": {}", check.detail));
            assert_eq!(*line, expected, "{id}");
        }
        assert_eq!(
            lines.last().copied(),
            Some(format!("result: {}", report.result.as_str()).as_str()),
            "{id}"
        );
        assert!(!text.starts_with('{'), "{id}: not JSON");
    }
}

#[test]
fn text_output_names_the_failed_check_and_its_code() {
    let case = Case::vector("R-004");
    let report = case.report();
    let failed = report
        .checks
        .iter()
        .find(|check| check.status == CheckStatus::Fail)
        .expect("a failed check");
    let output = run(with(&case, &["--format", "text"]));
    let text = stdout(&output);
    let code = failed.code.expect("a code").as_str();
    assert!(
        text.lines()
            .any(|line| line.starts_with(&format!("fail {} {code}: ", failed.id))),
        "{text}"
    );
    assert!(text.ends_with("result: invalid\n"), "{text}");
}

#[test]
fn inputs_of_later_slices_are_passed_to_the_core_and_never_ignored() {
    let case = Case::vector("R-001");
    let dir = scratch("later-inputs");
    let file = |name: &str, contents: &[u8]| {
        let path = dir.join(name);
        fs::write(&path, contents).expect("write");
        path
    };
    let checkpoint = file("checkpoint.json", b"{\"checkpoint\":1}");
    let inclusion = file("inclusion.cose", b"an inclusion receipt");
    let attestation_a = file("a.cose", b"first attestation");
    let attestation_b = file("b.cose", b"second attestation");
    let policy = file("policy.json", b"{\"policy\":1}");
    let engine = file("engine.wasm", b"\0asm");
    let proof_a = file("p1.cbor", b"first proof");
    let proof_b = file("p2.cbor", b"second proof");
    let bundle = case.bundle();
    let attestations: [&[u8]; 2] = [b"first attestation", b"second attestation"];
    let proofs = [
        SmtProof::new(b"first proof".to_vec()),
        SmtProof::new(b"second proof".to_vec()),
    ];
    let argument = |path: &Path| path.to_string_lossy().into_owned();

    let attempts: Vec<(&str, Vec<String>, Report)> = vec![
        (
            "--checkpoint",
            vec!["--checkpoint".into(), argument(&checkpoint)],
            case.core(&bundle, None, |inputs, _| {
                inputs.checkpoint = Some(b"{\"checkpoint\":1}");
            }),
        ),
        (
            "--inclusion",
            vec!["--inclusion".into(), argument(&inclusion)],
            case.core(&bundle, None, |inputs, _| {
                inputs.inclusion_receipt = Some(b"an inclusion receipt");
            }),
        ),
        (
            "--attestation twice",
            vec![
                "--attestation".into(),
                argument(&attestation_a),
                "--attestation".into(),
                argument(&attestation_b),
            ],
            case.core(&bundle, None, |inputs, _| {
                inputs.attestations = &attestations;
            }),
        ),
        (
            "--policy",
            vec!["--policy".into(), argument(&policy)],
            case.core(&bundle, None, |inputs, _| {
                inputs.policy_document = Some(b"{\"policy\":1}");
            }),
        ),
        (
            "--policy --engine --reexecute",
            vec![
                "--policy".into(),
                argument(&policy),
                "--engine".into(),
                argument(&engine),
                "--reexecute".into(),
            ],
            case.core(&bundle, None, |inputs, _| {
                inputs.policy_document = Some(b"{\"policy\":1}");
            }),
        ),
        (
            "--nullifier-proof twice",
            vec![
                "--nullifier-proof".into(),
                argument(&proof_a),
                "--nullifier-proof".into(),
                argument(&proof_b),
            ],
            case.core(&bundle, None, |inputs, _| {
                inputs.nullifier_proofs = &proofs;
            }),
        ),
    ];
    for (flag, extra, expected) in attempts {
        let mut args = case.args();
        args.extend(extra.into_iter().map(OsString::from));
        let output = run(&args);
        assert_eq!(code(&output), 2, "{flag}: {}", stderr(&output));
        assert_eq!(stdout(&output), expected.to_json(), "{flag}");
        assert!(
            expected
                .checks
                .iter()
                .any(|check| check.status == CheckStatus::Unsupported),
            "{flag}: the core says that the input is not verified"
        );
    }
}

#[test]
fn a_status_list_that_is_given_is_verified_and_a_file_that_is_not_one_is_invalid() {
    let case = Case::vector("R-001");
    let dir = scratch("status-list-flag");
    let tsl = dir.join("status.bin");
    fs::write(&tsl, b"a status list token").expect("write");
    let bundle = case.bundle();
    let expected = case.core(&bundle, None, |inputs, _| {
        inputs.status_list_token = Some(b"a status list token");
    });
    let mut args = case.args();
    args.extend([OsString::from("--status-list"), tsl.into_os_string()]);
    let output = run(&args);
    assert_eq!(code(&output), 1, "{}", stderr(&output));
    assert_eq!(stdout(&output), expected.to_json());
    assert_eq!(expected.result, Result3::Invalid);
    assert_eq!(expected.code(), Some(Code::StatusToken));
    assert!(
        expected
            .checks
            .iter()
            .all(|check| check.status != CheckStatus::Unsupported),
        "the core verifies a status list that is given"
    );
}

#[test]
fn a_key_binding_jwt_that_is_given_is_verified_and_a_wrong_one_is_invalid() {
    let case = Case::vector("R-001");
    let dir = scratch("kb-jwt-flags");
    let kb = dir.join("kb.txt");
    fs::write(&kb, b"a.key.binding\n").expect("write");
    let bundle = case.bundle();
    let expected = case.core(&bundle, None, |inputs, options| {
        inputs.kb_jwt = Some("a.key.binding");
        options.expected_aud = Some("https://bank.example".into());
        options.expected_nonce = Some("n-0S6".into());
    });
    assert_eq!(expected.result, Result3::Invalid);
    assert_eq!(expected.code(), Some(Code::KbJwt));
    let mut args = case.args();
    args.extend(
        [
            "--kb-jwt",
            kb.to_str().expect("a path"),
            "--aud",
            "https://bank.example",
            "--nonce",
            "n-0S6",
        ]
        .map(OsString::from),
    );
    let output = run(&args);
    assert_eq!(code(&output), 1, "{}", stderr(&output));
    assert_eq!(stdout(&output), expected.to_json());
}

/// The receipt of `case` with its key binding JWT moved out of the header into a file, as `(receipt, file)`.
fn with_the_key_binding_jwt_apart(case: &Case, name: &str) -> (PathBuf, PathBuf) {
    let dir = scratch(name);
    let mut receipt: Value =
        serde_json::from_slice(&fs::read(case.input("receipt.json")).expect("receipt"))
            .expect("JSON");
    let token = receipt["signatures"][0]["header"]
        .as_object_mut()
        .expect("a header")
        .remove("kb_jwt")
        .expect("a kb_jwt");
    let receipt_path = dir.join("receipt.json");
    fs::write(&receipt_path, receipt.to_string()).expect("write");
    let token_path = dir.join("kb.jwt");
    fs::write(
        &token_path,
        format!("{}\n", token.as_str().expect("a string")),
    )
    .expect("write");
    (receipt_path, token_path)
}

fn key_binding_check(report: &Value) -> &Value {
    report["checks"]
        .as_array()
        .expect("checks")
        .iter()
        .find(|check| check["id"] == "key_binding")
        .expect("the key binding check")
}

fn key_binding_flags(case: &Case, file: Option<&Path>) -> Vec<OsString> {
    let mut flags: Vec<OsString> = Vec::new();
    if let Some(file) = file {
        flags.extend(["--kb-jwt".into(), file.into()]);
    }
    flags.extend([
        "--aud".into(),
        case.expected_aud.clone().expect("expected_aud").into(),
        "--nonce".into(),
        case.expected_nonce.clone().expect("expected_nonce").into(),
    ]);
    flags
}

#[test]
fn a_key_binding_jwt_in_a_file_is_verified_with_the_audience_and_the_nonce() {
    let case = Case::presentation("P-007");
    let (receipt, token) = with_the_key_binding_jwt_apart(&case, "kb-apart-valid");
    let mut args = case.args();
    args[1] = receipt.into();
    args.extend(key_binding_flags(&case, Some(&token)));
    let output = run(&args);
    assert_eq!(code(&output), 0, "{}", stderr(&output));
    assert!(output.stderr.is_empty(), "{}", stderr(&output));
    let report: Value = serde_json::from_str(&stdout(&output)).expect("a JSON report");
    assert_eq!(report["result"], "valid");
    assert_eq!(key_binding_check(&report)["status"], "pass");
    assert_eq!(
        output.stdout,
        fs::read(case.dir.join("expected/report.json")).expect("a frozen report"),
        "the place of the token does not change the report"
    );
}

#[test]
fn a_key_binding_jwt_in_a_file_for_another_nonce_or_audience_is_e_kb_jwt() {
    let case = Case::presentation("P-007");
    let (receipt, token) = with_the_key_binding_jwt_apart(&case, "kb-apart-wrong");
    for (what, aud, nonce, detail) in [
        (
            "nonce",
            case.expected_aud.clone().expect("aud"),
            "n-another".to_owned(),
            "nonce is not the expected nonce",
        ),
        (
            "audience",
            "https://another.example".to_owned(),
            case.expected_nonce.clone().expect("nonce"),
            "aud is not the expected audience",
        ),
    ] {
        let mut args = case.args();
        args[1] = receipt.clone().into();
        args.extend([
            "--kb-jwt".into(),
            token.clone().into(),
            "--aud".into(),
            aud.into(),
            "--nonce".into(),
            nonce.into(),
        ]);
        let output = run(&args);
        assert_eq!(code(&output), 1, "{what}: {}", stderr(&output));
        let report: Value = serde_json::from_str(&stdout(&output)).expect("a JSON report");
        assert_eq!(report["result"], "invalid", "{what}");
        let check = key_binding_check(&report);
        assert_eq!(check["status"], "fail", "{what}");
        assert_eq!(check["code"], "E_KB_JWT", "{what}");
        assert!(
            check["detail"].as_str().expect("a detail").contains(detail),
            "{what}: {check}"
        );
    }
}

#[test]
fn the_same_key_binding_jwt_in_the_header_and_in_a_file_is_valid_and_another_one_is_not() {
    let case = Case::presentation("P-007");
    let dir = scratch("kb-both");
    let token = kb_jwt_of(&case).expect("a kb_jwt");
    let identical = dir.join("identical.jwt");
    fs::write(&identical, format!("{token}\n")).expect("write");
    let mut args = case.args();
    args.extend(key_binding_flags(&case, Some(&identical)));
    let output = run(&args);
    assert_eq!(code(&output), 0, "{}", stderr(&output));
    assert_eq!(
        output.stdout,
        fs::read(case.dir.join("expected/report.json")).expect("a frozen report")
    );

    let other = kb_jwt_of(&Case::presentation("P-010")).expect("a kb_jwt");
    assert_ne!(other, token);
    let different = dir.join("different.jwt");
    fs::write(&different, other).expect("write");
    let mut args = case.args();
    args.extend(key_binding_flags(&case, Some(&different)));
    let output = run(&args);
    assert_eq!(code(&output), 1, "{}", stderr(&output));
    let report: Value = serde_json::from_str(&stdout(&output)).expect("a JSON report");
    let check = key_binding_check(&report);
    assert_eq!(check["code"], "E_KB_JWT");
    assert!(
        check["detail"]
            .as_str()
            .expect("a detail")
            .contains("not the same"),
        "{check}"
    );
}

#[test]
fn the_audience_and_the_nonce_are_asked_of_a_key_binding_jwt_in_the_header_without_a_file() {
    let case = Case::presentation("P-007");
    let mut args = case.args();
    args.extend(key_binding_flags(&case, None));
    let output = run(&args);
    assert_eq!(code(&output), 0, "{}", stderr(&output));
    assert_eq!(
        output.stdout,
        fs::read(case.dir.join("expected/report.json")).expect("a frozen report")
    );

    let detail = |report: &Value| -> String {
        let check = key_binding_check(report);
        assert_eq!(check["code"], "E_KB_JWT", "{check}");
        check["detail"].as_str().expect("a detail").to_owned()
    };
    let asked = |aud: &str, nonce: &str| {
        let mut args = case.args();
        args.extend(["--aud".into(), aud.into(), "--nonce".into(), nonce.into()]);
        let output = run(&args);
        assert_eq!(code(&output), 1, "{}", stderr(&output));
        detail(&serde_json::from_str(&stdout(&output)).expect("a JSON report"))
    };
    let aud = case.expected_aud.clone().expect("aud");
    let nonce = case.expected_nonce.clone().expect("nonce");
    assert!(asked("https://another.example", &nonce).contains("aud is not the expected audience"));
    assert!(asked(&aud, "n-another").contains("nonce is not the expected nonce"));

    let output = run(case.args());
    assert_eq!(code(&output), 1, "{}", stderr(&output));
    let report: Value = serde_json::from_str(&stdout(&output)).expect("a JSON report");
    assert!(detail(&report).contains("no expected audience"), "{report}");

    for half in [["--nonce", nonce.as_str()], ["--aud", aud.as_str()]] {
        let mut args = case.args();
        args.extend(half.map(OsString::from));
        let output = run(&args);
        assert_eq!(code(&output), 64, "{}", stderr(&output));
        assert!(stdout(&output).is_empty(), "{}", stdout(&output));
    }

    let plain = Case::vector("R-001");
    let output = run(with(
        &plain,
        &["--aud", "https://bank.example", "--nonce", "n-1"],
    ));
    assert_eq!(code(&output), 0, "{}", stderr(&output));
    let report: Value = serde_json::from_str(&stdout(&output)).expect("a JSON report");
    assert_eq!(key_binding_check(&report)["status"], "skipped");
}

#[test]
fn a_key_binding_jwt_that_is_given_is_verified_also_when_the_verifier_is_the_audience() {
    let case = Case::presentation("P-007");
    let mut args = case.args();
    args.push("--i-am-audience".into());
    args.extend([
        "--aud".into(),
        case.expected_aud.clone().expect("aud").into(),
    ]);
    args.extend(["--nonce".into(), "n-another".into()]);
    let output = run(&args);
    assert_eq!(code(&output), 1, "{}", stderr(&output));
    let report: Value = serde_json::from_str(&stdout(&output)).expect("a JSON report");
    let check = key_binding_check(&report);
    assert_eq!(check["code"], "E_KB_JWT");
    assert!(
        check["detail"]
            .as_str()
            .expect("a detail")
            .contains("nonce is not the expected nonce"),
        "{check}"
    );
}

#[test]
fn a_key_binding_jwt_outside_the_first_header_is_e_kb_jwt_even_when_the_one_in_the_header_is_right()
{
    let case = Case::presentation("P-007");
    let dir = scratch("kb-misplaced");
    let original: Value =
        serde_json::from_slice(&fs::read(case.input("receipt.json")).expect("receipt"))
            .expect("JSON");
    let token = original["signatures"][0]["header"]["kb_jwt"].clone();
    let mut top = original.clone();
    top["kb_jwt"] = token.clone();
    let mut entry = original.clone();
    entry["signatures"][0]["kb_jwt"] = token.clone();
    let mut moved = original.clone();
    moved["signatures"][0]["header"]
        .as_object_mut()
        .expect("a header")
        .remove("kb_jwt");
    moved["kb_jwt"] = token;
    for (what, receipt) in [
        ("a copy at the top level", &top),
        ("a copy beside the header", &entry),
        ("only at the top level", &moved),
    ] {
        let file = dir.join("receipt.json");
        fs::write(&file, receipt.to_string()).expect("write");
        let mut args = case.args();
        args[1] = file.into();
        args.extend(key_binding_flags(&case, None));
        let output = run(&args);
        assert_eq!(code(&output), 1, "{what}: {}", stderr(&output));
        let report: Value = serde_json::from_str(&stdout(&output)).expect("a JSON report");
        assert_eq!(report["result"], "invalid", "{what}");
        let check = key_binding_check(&report);
        assert_eq!(check["status"], "fail", "{what}");
        assert_eq!(check["code"], "E_KB_JWT", "{what}");
        assert!(
            check["detail"]
                .as_str()
                .expect("a detail")
                .contains("not in the unprotected header of the first signature"),
            "{what}: {check}"
        );
    }
}

#[test]
fn whitespace_around_the_key_binding_jwt_in_the_file_is_ignored_and_inside_it_is_not() {
    let case = Case::presentation("P-007");
    let dir = scratch("kb-whitespace");
    let token = kb_jwt_of(&case).expect("a kb_jwt");
    for (name, text) in [
        ("spaces", format!("  {token}  ")),
        ("lines", format!("\n\n{token}\r\n\r\n")),
        ("tabs", format!("\t{token}\t\n")),
    ] {
        let file = dir.join(name);
        fs::write(&file, text).expect("write");
        let mut args = case.args();
        args.extend(key_binding_flags(&case, Some(&file)));
        let output = run(&args);
        assert_eq!(code(&output), 0, "{name}: {}", stderr(&output));
    }
    let inside = dir.join("inside");
    fs::write(&inside, format!("{} {}", &token[..10], &token[10..])).expect("write");
    let mut args = case.args();
    args.extend(key_binding_flags(&case, Some(&inside)));
    let output = run(&args);
    assert_eq!(code(&output), 1, "{}", stderr(&output));
}

#[test]
fn the_text_output_shows_the_key_binding_check_as_the_core_reports_it() {
    for (id, exit) in [("P-007", 0), ("P-008", 1), ("P-011", 1), ("P-012", 0)] {
        let case = Case::presentation(id);
        let mut args = case.args();
        if kb_jwt_of(&case).is_some() {
            args.extend(key_binding_flags(&case, None));
        }
        args.extend(["--format".into(), "text".into()]);
        let output = run(&args);
        assert_eq!(code(&output), exit, "{id}: {}", stderr(&output));
        let report = case.report();
        let text = stdout(&output);
        let lines: Vec<&str> = text.lines().collect();
        assert_eq!(lines.len(), report.checks.len() + 1, "{id}: {text}");
        let check = report
            .checks
            .iter()
            .find(|check| check.id == "key_binding")
            .expect("the key binding check");
        let mut expected = format!("{} key_binding", check.status.as_str());
        if let Some(code) = check.code {
            expected.push_str(&format!(" {code}"));
        }
        expected.push_str(&format!(": {}", check.detail));
        assert!(
            lines.contains(&expected.as_str()),
            "{id}: {expected}\n{text}"
        );
        assert_eq!(
            lines.last().copied(),
            Some(format!("result: {}", report.result.as_str()).as_str()),
            "{id}"
        );
        let json = run({
            let mut json_args = args.clone();
            json_args.truncate(json_args.len() - 2);
            json_args
        });
        assert_eq!(json.stdout, report.to_json().into_bytes(), "{id}");
    }
}

#[test]
fn the_help_of_the_key_binding_flags_says_what_they_do_now() {
    let output = run(["receipt", "--help"]);
    assert_eq!(code(&output), 0);
    let help = stdout(&output);
    let line = |flag: &str| -> String {
        help.lines()
            .find(|line| line.trim_start().starts_with(flag))
            .unwrap_or_else(|| panic!("{flag}: {help}"))
            .to_owned()
    };
    for flag in ["--kb-jwt", "--aud", "--nonce", "--i-am-audience"] {
        let text = line(flag);
        assert!(!text.contains("not verified"), "{flag}: {text}");
        assert!(!text.contains("this version"), "{flag}: {text}");
    }
    let kb_jwt = line("--kb-jwt");
    assert!(kb_jwt.contains("step 9"), "{kb_jwt}");
    assert!(kb_jwt.contains("holder key"), "{kb_jwt}");
    assert!(kb_jwt.contains("--aud"), "{kb_jwt}");
    assert!(kb_jwt.contains("--nonce"), "{kb_jwt}");
    assert!(kb_jwt.contains("signatures[0].header.kb_jwt"), "{kb_jwt}");
    assert!(kb_jwt.contains("whitespace"), "{kb_jwt}");
    assert!(kb_jwt.contains("anywhere else"), "{kb_jwt}");
    assert!(kb_jwt.contains("protected"), "{kb_jwt}");
    assert!(line("--aud").contains("header"), "{}", line("--aud"));
    assert!(line("--aud").contains("--nonce"), "{}", line("--aud"));
    assert!(line("--nonce").contains("header"), "{}", line("--nonce"));
    assert!(line("--nonce").contains("--aud"), "{}", line("--nonce"));
    assert!(
        line("--i-am-audience").contains("verified"),
        "{}",
        line("--i-am-audience")
    );
    for flag in ["--checkpoint", "--inclusion", "--attestation"] {
        assert!(
            line(flag).contains("not verified in this version"),
            "{flag}"
        );
    }
}

#[test]
fn disclosures_are_read_from_a_list_or_from_a_receipt_and_verified() {
    let case = Case::vector("R-001");
    let dir = scratch("disclosures");
    let bundle = case.bundle();

    let from_receipt = run(with(
        &case,
        &[
            "--disclosures",
            &case.input("receipt.json").to_string_lossy(),
        ],
    ));
    assert_eq!(code(&from_receipt), 0, "{}", stderr(&from_receipt));
    assert_eq!(stdout(&from_receipt), case.report().to_json());

    let stray = dir.join("stray.json");
    fs::write(&stray, "[\"WyJzYWx0IiwibmFtZSIsInZhbHVlIl0\"]").expect("write");
    let output = run(with(&case, &["--disclosures", &stray.to_string_lossy()]));
    assert_ne!(
        stdout(&output),
        case.report().to_json(),
        "the stray disclosure is applied"
    );
    let supplied = [Disclosure::new("WyJzYWx0IiwibmFtZSIsInZhbHVlIl0")];
    let core = case.core(&bundle, None, |inputs, _| {
        inputs.disclosures = Some(&supplied);
    });
    assert_eq!(stdout(&output), core.to_json());
    assert_eq!(code(&output), i32::from(core.exit_code()));
    assert_eq!(code(&output), 1);
    assert!(
        stdout(&output).contains("E_DISCLOSURE_DIGEST"),
        "{}",
        stdout(&output)
    );

    for (what, contents) in [
        ("a list that is not JSON", "[\"abc\""),
        ("a number", "17"),
        ("a list with a number in it", "[\"abc\", 1]"),
        ("an object that is not a receipt", "{}"),
    ] {
        let file = dir.join("bad.json");
        fs::write(&file, contents).expect("write");
        let output = run(with(&case, &["--disclosures", &file.to_string_lossy()]));
        assert_eq!(code(&output), 3, "{what}: {}", stderr(&output));
        assert!(output.stdout.is_empty(), "{what}");
    }
}

#[test]
fn a_disclosures_file_that_is_a_receipt_gets_the_refusals_the_receipt_would_get() {
    let case = Case::vector("R-001");
    let dir = scratch("disclosures-receipt");
    let receipt: Value =
        serde_json::from_slice(&fs::read(case.input("receipt.json")).expect("receipt"))
            .expect("JSON");
    let list = receipt["signatures"][0]["header"]["disclosures"].clone();
    assert!(list.as_array().is_some_and(|list| !list.is_empty()));

    let accepted = |name: &str, value: &Value| {
        let file = dir.join(name);
        fs::write(&file, value.to_string()).expect("write");
        run(with(&case, &["--disclosures", &file.to_string_lossy()]))
    };
    let output = accepted("array.json", &list);
    assert_eq!(code(&output), 0, "an array: {}", stderr(&output));
    assert_eq!(stdout(&output), case.report().to_json());
    let output = accepted("receipt.json", &receipt);
    assert_eq!(code(&output), 0, "a receipt: {}", stderr(&output));
    assert_eq!(stdout(&output), case.report().to_json());

    let mut later = receipt.clone();
    later["signatures"][1]["header"] = serde_json::json!({"disclosures": list});
    let mut top = receipt.clone();
    top["disclosures"] = list.clone();
    let mut beside = receipt.clone();
    beside["signatures"][0]["disclosures"] = list.clone();
    let mut mixed = receipt.clone();
    mixed["protected"] = receipt["signatures"][0]["protected"].clone();
    let mut mixed_header = receipt.clone();
    mixed_header["header"] = serde_json::json!({"disclosures": ["bad"]});
    for (what, value) in [
        ("disclosures in a later header", &later),
        ("disclosures at the top level", &top),
        ("disclosures beside the header", &beside),
        ("the general and flattened syntaxes mixed", &mixed),
        ("a flattened header beside signatures", &mixed_header),
    ] {
        let output = accepted("refused.json", value);
        assert_eq!(code(&output), 3, "{what}: {}", stderr(&output));
        assert!(output.stdout.is_empty(), "{what}");
        let message = stderr(&output);
        assert!(
            message.contains("cannot read disclosures"),
            "{what}: {message}"
        );
        assert!(message.contains("E_PARSE"), "{what}: {message}");
    }
}

#[test]
fn a_disclosures_file_that_is_a_receipt_with_a_bad_header_names_the_code_of_the_envelope() {
    let case = Case::vector("R-001");
    let dir = scratch("disclosures-code");
    let mut receipt: Value =
        serde_json::from_slice(&fs::read(case.input("receipt.json")).expect("receipt"))
            .expect("JSON");
    receipt["signatures"][1]["header"] = serde_json::json!({"x5c": []});
    let file = dir.join("receipt.json");
    fs::write(&file, receipt.to_string()).expect("write");
    let output = run(with(&case, &["--disclosures", &file.to_string_lossy()]));
    assert_eq!(code(&output), 3, "{}", stderr(&output));
    assert!(output.stdout.is_empty());
    let message = stderr(&output);
    assert!(message.contains("E_HEADER_FORBIDDEN"), "{message}");
    assert!(!message.contains("E_PARSE"), "{message}");
    assert!(message.contains("refused as a receipt"), "{message}");
    assert!(!message.contains("neither a list"), "{message}");

    let help = stdout(&run(["receipt", "--help"]));
    let line = help
        .lines()
        .find(|line| line.trim_start().starts_with("--disclosures"))
        .expect("the --disclosures flag");
    assert!(line.contains("exit 3"), "{line}");
    assert!(line.contains("code"), "{line}");
}

#[test]
fn a_clock_is_taken_from_the_system_only_when_now_is_not_given() {
    let case = Case::vector("R-001");
    let mut args = case.args();
    args.drain(6..8);
    let seconds = || {
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .expect("a clock after 1970")
            .as_secs()
    };
    let before = seconds();
    let output = run(&args);
    let after = seconds();
    let bundle = case.bundle();
    let candidates: Vec<String> = (before..=after)
        .map(|now| {
            let mut options = case.options();
            options.now = now;
            let inputs = Inputs::new(&bundle);
            verify_receipt(
                &fs::read(case.input("receipt.json")).expect("receipt"),
                &inputs,
                &options,
            )
            .to_json()
        })
        .collect();
    assert!(
        candidates.contains(&stdout(&output)),
        "the report is the core's report at a time between {before} and {after}: {}",
        stdout(&output)
    );
}

#[test]
fn files_that_cannot_be_read_are_input_errors() {
    let case = Case::vector("R-001");
    let dir = scratch("files");

    let directory = dir.join("a-directory");
    fs::create_dir(&directory).expect("mkdir");
    let mut args = case.args();
    args[1] = directory.clone().into();
    let output = run(&args);
    assert_eq!(
        code(&output),
        3,
        "a directory as the receipt: {}",
        stderr(&output)
    );
    assert!(output.stdout.is_empty());
    assert!(
        stderr(&output).contains("a-directory"),
        "{}",
        stderr(&output)
    );

    let mut args = case.args();
    args[3] = directory.into();
    assert_eq!(code(&run(&args)), 3, "a directory as the bundle");

    let oversized = dir.join("oversized.json");
    fs::File::create(&oversized)
        .expect("create")
        .set_len(MAX_INPUT_BYTES + 1)
        .expect("a sparse file");
    let mut args = case.args();
    args[1] = oversized.clone().into();
    let output = run(&args);
    assert_eq!(
        code(&output),
        3,
        "an oversized receipt: {}",
        stderr(&output)
    );
    assert!(stderr(&output).contains("larger"), "{}", stderr(&output));

    let mut args = case.args();
    args[3] = oversized.clone().into();
    assert_eq!(code(&run(&args)), 3, "an oversized bundle");

    let output = run(["jcs".as_ref(), oversized.as_os_str()]);
    assert_eq!(code(&output), 3, "an oversized file to canonicalize");

    let at_the_limit = dir.join("limit.json");
    let mut contents = vec![b'a'; usize::try_from(MAX_INPUT_BYTES).expect("a size")];
    contents[0] = b'"';
    let last = contents.len() - 1;
    contents[last] = b'"';
    fs::write(&at_the_limit, contents).expect("write");
    let mut args = case.args();
    args[1] = at_the_limit.into();
    let output = run(&args);
    assert_eq!(
        code(&output),
        1,
        "a receipt of the largest size that is read is judged by the core, which rejects it as too big: {}",
        stderr(&output)
    );
    let report: Value = serde_json::from_str(&stdout(&output)).expect("a JSON report");
    assert_eq!(report["checks"][0]["code"], "E_SIZE");
}

#[test]
fn a_receipt_that_is_not_well_formed_json_is_an_input_error() {
    let case = Case::vector("R-001");
    let dir = scratch("not-json");
    let whole = fs::read(case.input("receipt.json")).expect("receipt");
    let mut trailing = whole.clone();
    trailing.extend_from_slice(b" trailing");
    let mut bom = b"\xef\xbb\xbf".to_vec();
    bom.extend_from_slice(&whole);
    let files: Vec<(&str, Vec<u8>)> = vec![
        ("empty", Vec::new()),
        ("binary", b"\xff\xfe not a receipt".to_vec()),
        ("text", b"this is not JSON".to_vec()),
        ("truncated", whole[..whole.len() / 2].to_vec()),
        ("trailing garbage", trailing),
        ("byte order mark", bom),
        ("two values", b"{} {}".to_vec()),
        (
            "a repeated key, then truncated",
            b"{\"a\":1,\"a\":2,".to_vec(),
        ),
        ("a float, then truncated", b"{\"a\":1.5,\"b\":".to_vec()),
        (
            "an integer beyond 2^53, then a stray byte",
            b"[9007199254740993, }".to_vec(),
        ),
        (
            "a repeated key, then trailing text",
            b"{\"a\":1,\"a\":2} x".to_vec(),
        ),
    ];
    for (what, contents) in files {
        let file = dir.join("receipt.json");
        fs::write(&file, contents).expect("write");
        let mut args = case.args();
        args[1] = file.into();
        let output = run(&args);
        assert_eq!(code(&output), 3, "{what}: {}", stderr(&output));
        assert!(output.stdout.is_empty(), "{what}: no report");
        assert!(
            stderr(&output).contains("JSON"),
            "{what}: {}",
            stderr(&output)
        );
    }
}

#[test]
fn a_file_that_breaks_a_profile_rule_before_its_syntax_error_is_still_not_well_formed() {
    let case = Case::vector("R-001");
    let dir = scratch("rule-then-syntax");
    let candidate = dir.join("candidate.json");
    for (what, contents) in [
        ("a repeated key", "{\"a\":1,\"a\":2,"),
        ("a float", "{\"a\":1.5,\"b\":"),
    ] {
        fs::write(&candidate, contents).expect("write");

        let mut args = case.args();
        args[3] = candidate.clone().into();
        let output = run(&args);
        assert_eq!(
            code(&output),
            3,
            "{what} as the bundle: {}",
            stderr(&output)
        );
        assert!(output.stdout.is_empty(), "{what}: no report");

        let output = run([
            OsStr::new("trust"),
            OsStr::new("show"),
            candidate.as_os_str(),
        ]);
        assert_eq!(
            code(&output),
            3,
            "{what} for trust show: {}",
            stderr(&output)
        );

        let mut args = case.args();
        args[1] = candidate.clone().into();
        let output = run(&args);
        assert_eq!(
            code(&output),
            3,
            "{what} as the receipt: {}",
            stderr(&output)
        );
        assert!(output.stdout.is_empty(), "{what}: no report");
    }
}

#[cfg(unix)]
#[test]
fn a_named_pipe_is_an_input_error_and_never_blocks() {
    use core::time::Duration;
    use std::process::Child;
    use std::time::Instant;

    fn finish(mut child: Child, what: &str) -> Output {
        let started = Instant::now();
        loop {
            if child.try_wait().expect("wait").is_some() {
                return child.wait_with_output().expect("output");
            }
            if started.elapsed() > Duration::from_secs(20) {
                let _ = child.kill();
                let _ = child.wait();
                panic!("{what}: the program blocks on a named pipe");
            }
            std::thread::sleep(Duration::from_millis(20));
        }
    }

    let case = Case::vector("R-001");
    let dir = scratch("fifo");
    let pipe = dir.join("pipe.json");
    let made = Command::new("mkfifo").arg(&pipe).status().expect("mkfifo");
    assert!(made.success(), "mkfifo works");
    let link = dir.join("link-to-pipe.json");
    std::os::unix::fs::symlink(&pipe, &link).expect("symlink");
    let regular = dir.join("regular.json");
    fs::copy(case.input("receipt.json"), &regular).expect("copy");
    let regular_link = dir.join("link-to-regular.json");
    std::os::unix::fs::symlink(&regular, &regular_link).expect("symlink");

    for (what, path) in [("a named pipe", &pipe), ("a link to a named pipe", &link)] {
        for position in [1_usize, 3] {
            let mut args = case.args();
            args[position] = path.clone().into();
            let child = binary()
                .args(&args)
                .stdin(Stdio::null())
                .stdout(Stdio::piped())
                .stderr(Stdio::piped())
                .spawn()
                .expect("the binary starts");
            let output = finish(child, what);
            assert_eq!(
                code(&output),
                3,
                "{what} at {position}: {}",
                stderr(&output)
            );
            assert!(output.stdout.is_empty(), "{what}: no report");
            assert!(
                stderr(&output).contains("not a regular file"),
                "{what}: {}",
                stderr(&output)
            );
        }
    }

    let mut args = case.args();
    args[1] = regular_link.into();
    let output = run(&args);
    assert_eq!(
        code(&output),
        0,
        "a link to a regular file is read: {}",
        stderr(&output)
    );
}

#[test]
fn a_receipt_that_is_json_but_not_a_receipt_is_judged_by_the_core() {
    let case = Case::vector("R-001");
    let dir = scratch("json-not-receipt");
    let bundle = case.bundle();
    for (what, contents) in [
        ("an empty object", "{}"),
        ("an array", "[]"),
        ("a string", "\"receipt\""),
        ("a float", "{\"signatures\": 1.5}"),
        ("a repeated key", "{\"a\": 1, \"a\": 2}"),
    ] {
        let file = dir.join("receipt.json");
        fs::write(&file, contents).expect("write");
        let mut args = case.args();
        args[1] = file.clone().into();
        let output = run(&args);
        assert_eq!(code(&output), 1, "{what}: {}", stderr(&output));
        let expected = verify_receipt(contents.as_bytes(), &Inputs::new(&bundle), &case.options());
        assert_eq!(stdout(&output), expected.to_json(), "{what}");
        let report: Value = serde_json::from_str(&stdout(&output)).expect("a JSON report");
        assert_eq!(report["result"], "invalid", "{what}");
    }
}

#[cfg(unix)]
#[test]
fn paths_that_are_not_utf8_are_accepted_and_reported_without_a_panic() {
    use std::os::unix::ffi::OsStrExt;

    let case = Case::vector("R-001");
    let dir = scratch("non-utf8");
    let odd = dir.join(OsStr::from_bytes(b"receipt-\xff\xfe.json"));
    fs::copy(case.input("receipt.json"), &odd).expect("copy");
    let mut args = case.args();
    args[1] = odd.into();
    let output = run(&args);
    assert_eq!(code(&output), 0, "{}", stderr(&output));
    assert_eq!(output.stdout, case.report().to_json().into_bytes());

    let missing = dir.join(OsStr::from_bytes(b"missing-\xc3\x28.json"));
    let mut args = case.args();
    args[1] = missing.into();
    let output = run(&args);
    assert_eq!(code(&output), 3);
    assert!(!stderr(&output).contains("panicked"), "{}", stderr(&output));
    assert!(stderr(&output).contains("missing-"), "{}", stderr(&output));

    let mut args = case.args();
    args.push("--kb-jwt".into());
    args.push(OsStr::from_bytes(b"kb.txt").into());
    args.push("--aud".into());
    args.push(OsStr::from_bytes(b"bank-\xff").into());
    args.push("--nonce".into());
    args.push("n".into());
    let output = run(&args);
    assert_eq!(
        code(&output),
        64,
        "a value that is not UTF-8: {}",
        stderr(&output)
    );
    assert!(!stderr(&output).contains("panicked"), "{}", stderr(&output));

    let output = run([OsStr::new("jcs"), OsStr::from_bytes(b"\xff\xff")]);
    assert_eq!(code(&output), 3);
}

#[test]
fn a_dash_is_a_file_name_and_standard_input_is_never_read() {
    let case = Case::vector("R-001");
    let mut args = case.args();
    args[1] = "-".into();
    let mut child = binary()
        .args(&args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("the binary starts");
    let receipt = fs::read(case.input("receipt.json")).expect("receipt");
    let mut stdin = child.stdin.take().expect("stdin");
    let _ = stdin.write_all(&receipt);
    drop(stdin);
    let output = child.wait_with_output().expect("the binary ends");
    assert_eq!(code(&output), 3, "{}", stderr(&output));
    assert!(output.stdout.is_empty());
}

#[test]
fn jcs_prints_the_canonical_bytes() {
    let output = run([
        OsStr::new("jcs"),
        vectors().join("TV-C/C-001/input/payload.json").as_os_str(),
    ]);
    assert_eq!(code(&output), 0, "{}", stderr(&output));
    assert_eq!(
        output.stdout,
        fs::read(vectors().join("TV-C/C-001/expected/canonical.json")).expect("canonical")
    );
    assert!(output.stderr.is_empty());

    let output = run([
        OsStr::new("jcs"),
        vectors().join("TV-C/C-005/input/payload.json").as_os_str(),
    ]);
    assert_eq!(code(&output), 0, "{}", stderr(&output));
    assert_eq!(stdout(&output), "{\"a\":2,\"b\":1}");
}

#[test]
fn jcs_rejects_what_the_profile_rejects_with_an_input_error() {
    for id in ["C-003", "C-004"] {
        let dir = vectors().join("TV-C").join(id);
        let output = run([
            OsStr::new("jcs"),
            dir.join("input/payload.json").as_os_str(),
        ]);
        assert_eq!(code(&output), 3, "{id}: {}", stderr(&output));
        assert!(output.stdout.is_empty(), "{id}");
        assert!(
            stderr(&output).contains("E_CANON"),
            "{id}: {}",
            stderr(&output)
        );
    }
    let dir = scratch("jcs");
    let file = dir.join("broken.json");
    fs::write(&file, "{\"a\":").expect("write");
    let output = run([OsStr::new("jcs"), file.as_os_str()]);
    assert_eq!(code(&output), 3);
    assert!(stderr(&output).contains("E_PARSE"), "{}", stderr(&output));
}

#[test]
fn trust_show_prints_the_bundle_and_says_whether_it_is_anchored() {
    let case = Case::vector("R-001");
    let trust = case.input("trust.json");
    let output = run([OsStr::new("trust"), OsStr::new("show"), trust.as_os_str()]);
    assert_eq!(code(&output), 0, "{}", stderr(&output));
    let shown = stdout(&output);
    let claims = case.bundle();
    assert!(shown.contains("profile: glemo-trust-bundle/1.0"), "{shown}");
    assert!(
        shown.contains(&format!("version: {}", claims.version())),
        "{shown}"
    );
    assert!(shown.contains(&format!("iat: {}", claims.iat())), "{shown}");
    assert!(shown.contains(&format!("exp: {}", claims.exp())), "{shown}");
    assert!(
        shown.contains(&format!(
            "pin: {}",
            base64url::encode(&claims.payload_hash())
        )),
        "{shown}"
    );
    assert!(shown.contains("anchored: no"), "{shown}");
    for root in &claims.claims().root_keys {
        assert!(shown.contains(&root.kid), "{shown}");
    }

    let output = run([
        OsStr::new("trust"),
        OsStr::new("show"),
        trust.as_os_str(),
        OsStr::new("--trust-pin"),
        OsStr::new(&case.pin()),
    ]);
    assert_eq!(code(&output), 0, "{}", stderr(&output));
    assert!(
        stdout(&output).contains("anchored: yes"),
        "{}",
        stdout(&output)
    );
}

#[test]
fn trust_show_exits_4_for_a_bundle_it_cannot_accept_and_3_for_a_file_it_cannot_read() {
    let case = Case::vector("R-001");
    let dir = scratch("trust-show");
    let trust = case.input("trust.json");
    let output = run([
        OsStr::new("trust"),
        OsStr::new("show"),
        trust.as_os_str(),
        OsStr::new("--trust-pin"),
        OsStr::new("AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"),
    ]);
    assert_eq!(code(&output), 4, "{}", stderr(&output));
    assert!(output.stdout.is_empty());

    let garbage = dir.join("garbage.json");
    fs::write(&garbage, "{}").expect("write");
    let output = run([OsStr::new("trust"), OsStr::new("show"), garbage.as_os_str()]);
    assert_eq!(code(&output), 4, "{}", stderr(&output));

    fs::write(&garbage, "not JSON").expect("write");
    let output = run([OsStr::new("trust"), OsStr::new("show"), garbage.as_os_str()]);
    assert_eq!(code(&output), 3, "{}", stderr(&output));
    let output = run([
        OsStr::new("trust"),
        OsStr::new("show"),
        garbage.as_os_str(),
        OsStr::new("--trust-pin"),
        OsStr::new("AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"),
    ]);
    assert_eq!(code(&output), 3, "{}", stderr(&output));

    let output = run([
        OsStr::new("trust"),
        OsStr::new("show"),
        dir.join("missing.json").as_os_str(),
    ]);
    assert_eq!(code(&output), 3, "{}", stderr(&output));
}

fn update_args(dir: &Path) -> Vec<OsString> {
    let options: Value =
        serde_json::from_slice(&fs::read(dir.join("input/options.json")).expect("options"))
            .expect("options.json is JSON");
    let mut args: Vec<OsString> = vec![
        "trust".into(),
        "update".into(),
        dir.join("input/candidate.json").into(),
        "--against".into(),
        dir.join("input/current.json").into(),
        "--trust-pin".into(),
        text(&dir.join("input/pin")).trim().into(),
        "--now".into(),
        options["now"].as_u64().expect("now").to_string().into(),
    ];
    if options["historical"].as_bool().expect("historical") {
        args.push("--historical".into());
    }
    args
}

#[test]
fn trust_update_reproduces_every_trust_bundle_vector() {
    let dirs = vector_dirs("TV-K");
    assert_eq!(dirs.len(), 7);
    for dir in dirs {
        let output = run(update_args(&dir));
        let expected = expected_exit(&dir);
        assert_eq!(
            code(&output),
            expected,
            "{}: {}",
            dir.display(),
            stderr(&output)
        );
        if expected == 0 {
            let shown = stdout(&output);
            let hash = text(&dir.join("expected/payload_hash"));
            assert!(
                shown
                    .lines()
                    .any(|line| line == format!("pin: {}", hash.trim())),
                "{}: {shown}",
                dir.display()
            );
            let warnings: Vec<String> = fs::read_to_string(dir.join("expected/warnings"))
                .unwrap_or_default()
                .lines()
                .map(|code| format!("warning: {code}"))
                .collect();
            let printed: Vec<String> = shown
                .lines()
                .filter(|line| line.starts_with("warning: "))
                .map(str::to_owned)
                .collect();
            assert_eq!(printed, warnings, "{}", dir.display());
            assert!(shown.starts_with("accepted\n"), "{shown}");
            assert!(output.stderr.is_empty());
        } else {
            assert!(output.stdout.is_empty(), "{}", dir.display());
            let error = text(&dir.join("expected/error"));
            assert!(
                stderr(&output).contains(error.trim()),
                "{}: {}",
                dir.display(),
                stderr(&output)
            );
        }
    }
}

#[test]
fn trust_update_needs_a_pin_for_the_bundle_it_holds() {
    let dir = vectors().join("TV-K/K-001");
    let mut args = update_args(&dir);
    args.drain(5..7);
    let output = run(&args);
    assert_eq!(code(&output), 4, "{}", stderr(&output));
    assert!(
        stderr(&output).contains("--trust-pin"),
        "{}",
        stderr(&output)
    );

    let scratch = scratch("update");
    let mut args = update_args(&dir);
    args[2] = scratch.join("missing.json").into();
    assert_eq!(code(&run(&args)), 3);
    let mut args = update_args(&dir);
    args[4] = scratch.join("missing.json").into();
    assert_eq!(code(&run(&args)), 3);
}

#[test]
fn vectors_run_passes_embedded_corpus() {
    let output = run(["vectors", "run"]);
    assert_eq!(code(&output), 0, "{}{}", stdout(&output), stderr(&output));
    assert!(output.stderr.is_empty(), "{}", stderr(&output));
    let shown = stdout(&output);
    let lines: Vec<&str> = shown.lines().collect();
    let total = 45 + 13 + 26 + 7 + 5 + 1;
    assert_eq!(lines.len(), total + 1, "{shown}");
    assert_eq!(
        lines.last().copied(),
        Some(format!("{total} passed, 0 failed").as_str())
    );
    for name in [
        "TV-R-001",
        "TV-R-047",
        "TV-P-001",
        "TV-P-013",
        "TV-S-001",
        "TV-S-010",
        "TV-S-023",
        "TV-S-026",
        "TV-K-001",
        "TV-K-007",
        "TV-C-001",
        "TV-C-005",
        "fixtures/authorization-receipt-with-mandate",
    ] {
        assert!(
            lines.contains(&format!("ok {name}").as_str()),
            "{name} is listed: {shown}"
        );
    }
    assert!(!shown.contains("TV-R-030"), "R-030 is deferred");
    assert!(!shown.contains("TV-R-035"), "R-035 is deferred");
}

#[test]
fn vectors_run_filters_by_name_with_a_glob() {
    let output = run(["vectors", "run", "--filter", "TV-R-*"]);
    assert_eq!(code(&output), 0, "{}", stderr(&output));
    assert_eq!(stdout(&output).lines().count(), 45 + 1);
    assert!(stdout(&output).ends_with("45 passed, 0 failed\n"));

    let output = run(["vectors", "run", "--filter", "TV-K-00?"]);
    assert_eq!(code(&output), 0);
    assert!(stdout(&output).ends_with("7 passed, 0 failed\n"));

    let output = run(["vectors", "run", "--filter", "TV-C-001"]);
    assert_eq!(code(&output), 0);
    assert_eq!(stdout(&output), "ok TV-C-001\n1 passed, 0 failed\n");

    let output = run(["vectors", "run", "--filter", "TV-P-*"]);
    assert_eq!(code(&output), 0, "{}", stderr(&output));
    assert_eq!(stdout(&output).lines().count(), 13 + 1);
    assert!(stdout(&output).ends_with("13 passed, 0 failed\n"));

    let output = run(["vectors", "run", "--filter", "TV-S-*"]);
    assert_eq!(code(&output), 0, "{}", stderr(&output));
    assert_eq!(stdout(&output).lines().count(), 26 + 1);
    assert!(stdout(&output).ends_with("26 passed, 0 failed\n"));

    let output = run(["vectors", "run", "--filter", "fixtures/*"]);
    assert_eq!(code(&output), 0);
    assert_eq!(
        stdout(&output),
        "ok fixtures/authorization-receipt-with-mandate\n1 passed, 0 failed\n"
    );

    let output = run(["vectors", "run", "--filter", "TV-X-*"]);
    assert_eq!(
        code(&output),
        64,
        "a filter that matches nothing is a usage error"
    );
    assert!(stdout(&output).is_empty());
    assert!(stderr(&output).contains("TV-X-*"), "{}", stderr(&output));
}

fn copy_tree(from: &Path, to: &Path) {
    fs::create_dir_all(to).expect("mkdir");
    for entry in fs::read_dir(from).expect("read_dir") {
        let entry = entry.expect("entry");
        let target = to.join(entry.file_name());
        if entry.path().is_dir() {
            copy_tree(&entry.path(), &target);
        } else {
            fs::copy(entry.path(), target).expect("copy");
        }
    }
}

fn corrupted(name: &str) -> PathBuf {
    let corpus = scratch(name).join("vectors");
    copy_tree(&vectors(), &corpus);
    corpus
}

fn run_corpus(corpus: &Path, filter: &str) -> Output {
    run([
        OsStr::new("vectors"),
        OsStr::new("run"),
        OsStr::new("--corpus"),
        corpus.as_os_str(),
        OsStr::new("--filter"),
        OsStr::new(filter),
    ])
}

#[test]
fn vectors_run_over_a_directory_passes_the_committed_corpus() {
    let corpus = corrupted("copy");
    let output = run_corpus(&corpus, "*");
    assert_eq!(code(&output), 0, "{}{}", stdout(&output), stderr(&output));
    assert!(
        stdout(&output).ends_with("97 passed, 0 failed\n"),
        "{}",
        stdout(&output)
    );
    assert_eq!(stdout(&output), stdout(&run(["vectors", "run"])));
}

#[test]
fn vectors_run_fails_when_a_vector_differs() {
    let corpus = corrupted("differs");
    let report = corpus.join("TV-R/R-001/expected/report.json");
    let mut bytes = fs::read(&report).expect("report");
    bytes[10] ^= 1;
    fs::write(&report, bytes).expect("write");
    let output = run_corpus(&corpus, "*");
    assert_eq!(code(&output), 1, "{}", stdout(&output));
    let shown = stdout(&output);
    assert!(shown.contains("FAIL TV-R-001: "), "{shown}");
    assert!(shown.contains("ok TV-R-002"), "{shown}");
    assert!(shown.ends_with("96 passed, 1 failed\n"), "{shown}");
}

#[test]
fn vectors_run_fails_on_each_kind_of_difference() {
    let corpus = corrupted("kinds");
    fs::write(corpus.join("TV-R/R-002/expected/exit_code"), "1\n").expect("write");
    fs::write(corpus.join("TV-K/K-001/expected/payload_hash"), "AAAA\n").expect("write");
    fs::write(corpus.join("TV-K/K-002/expected/error"), "E_REPLAY\n").expect("write");
    fs::write(corpus.join("TV-K/K-003/expected/exit_code"), "0\n").expect("write");
    fs::write(corpus.join("TV-K/K-005/expected/warnings"), "W_EXPIRED\n").expect("write");
    fs::write(corpus.join("TV-C/C-001/expected/canonical.json"), "{}").expect("write");
    fs::write(corpus.join("TV-C/C-003/expected/error"), "E_SIZE\n").expect("write");
    fs::remove_file(corpus.join("TV-R/R-003/expected/report.json")).expect("remove");
    let receipt = corpus.join("TV-R/R-001/input/receipt.json");
    let mut bytes = fs::read(&receipt).expect("receipt");
    let middle = bytes.len() / 2;
    bytes[middle] = if bytes[middle] == b'a' { b'b' } else { b'a' };
    fs::write(&receipt, bytes).expect("write");
    fs::write(corpus.join("TV-P/P-004/expected/report.json"), "{}").expect("write");
    fs::create_dir_all(corpus.join("TV-R/R-004/input/attestations")).expect("mkdir");
    fs::write(corpus.join("TV-R/R-004/input/attestations/a.cose"), "x").expect("write");
    fs::write(corpus.join("TV-K/K-004/expected/extra.json"), "{}").expect("write");
    fs::create_dir_all(corpus.join("TV-C/C-002/expected/nested")).expect("mkdir");
    fs::write(corpus.join("TV-P/P-006/expected/notes.txt"), "x").expect("write");

    let output = run_corpus(&corpus, "*");
    assert_eq!(code(&output), 1, "{}", stdout(&output));
    let shown = stdout(&output);
    for name in [
        "TV-R-002", "TV-K-001", "TV-K-002", "TV-K-003", "TV-K-005", "TV-C-001", "TV-C-003",
        "TV-R-001", "TV-R-003", "TV-P-004", "TV-R-004", "TV-K-004", "TV-C-002", "TV-P-006",
    ] {
        assert!(shown.contains(&format!("FAIL {name}: ")), "{name}: {shown}");
    }
    assert!(shown.contains("attestations"), "{shown}");
    assert!(shown.contains("extra.json"), "{shown}");
    assert!(shown.contains("nested"), "{shown}");
    assert!(shown.contains("notes.txt"), "{shown}");
    assert!(shown.ends_with("83 passed, 14 failed\n"), "{shown}");
}

#[test]
fn vectors_run_fails_a_vector_that_holds_anything_besides_input_and_expected() {
    let corpus = corrupted("vector-strays");
    fs::write(corpus.join("TV-R/R-001/stray.txt"), "x").expect("write");
    fs::create_dir_all(corpus.join("TV-K/K-001/other")).expect("mkdir");
    fs::write(corpus.join("TV-C/C-001/expected.json"), "{}").expect("write");
    fs::write(corpus.join("TV-P/P-004/notes.txt"), "x").expect("write");

    let output = run_corpus(&corpus, "*");
    assert_eq!(code(&output), 1, "{}{}", stdout(&output), stderr(&output));
    let shown = stdout(&output);
    for (name, entry) in [
        ("TV-R-001", "stray.txt"),
        ("TV-K-001", "other"),
        ("TV-C-001", "expected.json"),
        ("TV-P-004", "notes.txt"),
    ] {
        assert!(
            shown.contains(&format!("FAIL {name}: {entry} is not part of a vector")),
            "{name}: {shown}"
        );
    }
    assert!(shown.contains("ok TV-R-002"), "{shown}");
    assert!(shown.ends_with("93 passed, 4 failed\n"), "{shown}");
}

#[test]
fn vectors_run_rejects_a_suite_that_holds_a_file_that_is_not_a_vector() {
    for suite in ["TV-R", "TV-K", "TV-C", "TV-P", "TV-S", "fixtures"] {
        let corpus = corrupted(&format!("suite-stray-{suite}"));
        fs::write(corpus.join(suite).join("stray.json"), "{}").expect("write");
        let output = run_corpus(&corpus, "*");
        assert_eq!(code(&output), 3, "{suite}: {}", stdout(&output));
        assert!(stdout(&output).is_empty(), "{suite}: {}", stdout(&output));
        assert!(
            stderr(&output).contains(&format!("{suite}/stray.json is not a conformance vector")),
            "{suite}: {}",
            stderr(&output)
        );
    }
    let corpus = corrupted("suite-stray-directory");
    fs::create_dir_all(corpus.join("TV-R/other")).expect("mkdir");
    let output = run_corpus(&corpus, "*");
    assert_eq!(code(&output), 1, "{}", stdout(&output));
    assert!(
        stdout(&output).contains("not listed in MANIFEST.json"),
        "{}",
        stdout(&output)
    );
}

#[test]
fn vectors_run_checks_the_corpus_against_the_manifest() {
    let corpus = corrupted("manifest");
    fs::remove_file(corpus.join("TV-R/R-005/expected/exit_code")).expect("remove");
    fs::remove_dir_all(corpus.join("TV-R/R-006")).expect("remove");
    fs::remove_dir_all(corpus.join("TV-K/K-004")).expect("remove");
    fs::remove_dir_all(corpus.join("TV-C/C-002")).expect("remove");
    fs::remove_file(corpus.join("TV-R/R-007/input/pin")).expect("remove");
    copy_tree(&corpus.join("TV-R/R-001"), &corpus.join("TV-R/R-099"));
    fs::write(corpus.join("TV-R/R-008/expected/exit_code"), "2\n").expect("write");

    let output = run_corpus(&corpus, "*");
    assert_eq!(code(&output), 1, "{}", stdout(&output));
    let shown = stdout(&output);
    for name in [
        "TV-R-005", "TV-R-006", "TV-K-004", "TV-C-002", "TV-R-007", "TV-R-099", "TV-R-008",
    ] {
        assert!(shown.contains(&format!("FAIL {name}: ")), "{name}: {shown}");
    }
    assert!(shown.contains("TV-R-006: not in the corpus"), "{shown}");
    assert!(
        shown.contains("TV-R-099: not listed in MANIFEST.json"),
        "{shown}"
    );
    assert!(shown.ends_with("91 passed, 7 failed\n"), "{shown}");
    let failed = shown
        .lines()
        .filter(|line| line.starts_with("FAIL "))
        .count();
    assert_eq!(failed, 7, "{shown}");

    let output = run_corpus(&corpus, "TV-R-00[0-4]");
    assert_eq!(code(&output), 64, "a filter has no classes");
    let output = run_corpus(&corpus, "TV-R-001");
    assert_eq!(
        code(&output),
        0,
        "a vector outside the filter is not judged"
    );
}

#[test]
fn vectors_run_needs_the_manifest() {
    let corpus = corrupted("no-manifest");
    fs::remove_file(corpus.join("MANIFEST.json")).expect("remove");
    let output = run_corpus(&corpus, "*");
    assert_eq!(code(&output), 3, "{}", stderr(&output));
    assert!(
        stderr(&output).contains("MANIFEST.json"),
        "{}",
        stderr(&output)
    );

    fs::write(corpus.join("MANIFEST.json"), "not JSON").expect("write");
    let output = run_corpus(&corpus, "*");
    assert_eq!(code(&output), 3, "{}", stderr(&output));
}

#[test]
fn vectors_run_fails_a_vector_with_options_or_inputs_it_does_not_know() {
    let corpus = corrupted("unknown");
    let options = corpus.join("TV-R/R-001/input/options.json");
    fs::write(
        &options,
        "{\"historical\":false,\"max_skew\":300,\"now\":1793534520,\"strict_revocation\":false,\"teleport\":true}",
    )
    .expect("write");
    fs::write(corpus.join("TV-R/R-002/input/status.bin"), "a status list").expect("write");
    let options = corpus.join("TV-K/K-001/input/options.json");
    fs::write(
        &options,
        "{\"historical\":false,\"now\":1795700000,\"extra\":1}",
    )
    .expect("write");

    let output = run_corpus(&corpus, "*");
    assert_eq!(code(&output), 1, "{}", stdout(&output));
    let shown = stdout(&output);
    assert!(
        shown.contains("FAIL TV-R-001: unknown option teleport"),
        "{shown}"
    );
    assert!(
        shown.contains("FAIL TV-R-002: unknown input file status.bin"),
        "{shown}"
    );
    assert!(
        shown.contains("FAIL TV-K-001: unknown option extra"),
        "{shown}"
    );
    assert!(shown.ends_with("94 passed, 3 failed\n"), "{shown}");
}

#[test]
fn vectors_run_known_options_are_applied() {
    let corpus = corrupted("options");
    let options = corpus.join("TV-R/R-001/input/options.json");
    fs::write(
        &options,
        "{\"historical\":false,\"max_skew\":300,\"now\":1793534520,\"require_status\":true,\"strict_revocation\":false}",
    )
    .expect("write");
    let output = run_corpus(&corpus, "TV-R-001");
    assert_eq!(
        code(&output),
        1,
        "the report of a receipt that needs a status differs"
    );
    assert!(
        stdout(&output).contains("FAIL TV-R-001: the report differs"),
        "{}",
        stdout(&output)
    );
}

#[test]
fn a_warning_can_be_an_error_and_a_report_can_be_silent() {
    let case = Case::vector("R-001");
    let plain = run(case.args());
    assert_eq!(code(&plain), 0);
    let report = case.report();
    assert!(
        !report.warnings().is_empty(),
        "R-001 carries W_STATUS_UNKNOWN"
    );

    let output = run(with(&case, &["--warnings-as-errors"]));
    assert_eq!(code(&output), 1, "{}", stderr(&output));
    assert_eq!(output.stdout, plain.stdout, "the report is the same");

    let output = run(with(&case, &["--warnings-as-errors", "--format", "text"]));
    assert_eq!(code(&output), 1);

    let output = run(with(&case, &["--warnings-as-errors", "--require-status"]));
    assert_eq!(code(&output), 2, "an indeterminate result keeps its code");

    let invalid = Case::vector("R-004");
    let output = run(with(&invalid, &["--warnings-as-errors"]));
    assert_eq!(code(&output), 1);

    let dir = scratch("warnings-trust");
    let mut args = case.args();
    args[3] = dir.join("missing.json").into();
    args.push("--warnings-as-errors".into());
    assert_eq!(code(&run(&args)), 3, "an input error keeps its code");

    let historical = Case::vector("R-019");
    assert!(historical.report().warnings().len() >= 2);
    assert_eq!(code(&run(with(&historical, &[]))), 0);
    assert_eq!(code(&run(with(&historical, &["--warnings-as-errors"]))), 1);
}

#[test]
fn quiet_prints_no_report_and_keeps_the_exit_code() {
    for (id, extra, expected) in [
        ("R-001", vec![], 0),
        ("R-004", vec![], 1),
        ("R-001", vec!["--require-status"], 2),
        ("R-001", vec!["--warnings-as-errors"], 1),
    ] {
        let case = Case::vector(id);
        let mut args = extra.clone();
        args.push("--quiet");
        let output = run(with(&case, &args));
        assert_eq!(
            code(&output),
            expected,
            "{id} {extra:?}: {}",
            stderr(&output)
        );
        assert!(output.stdout.is_empty(), "{id} {extra:?}");
        assert!(
            output.stderr.is_empty(),
            "{id} {extra:?}: {}",
            stderr(&output)
        );
    }
    let case = Case::vector("R-001");
    let output = run(with(&case, &["--quiet", "--format", "text"]));
    assert_eq!(code(&output), 0);
    assert!(output.stdout.is_empty());

    let mut args = case.args();
    args[3] = scratch("quiet").join("missing.json").into();
    args.push("--quiet".into());
    let output = run(&args);
    assert_eq!(code(&output), 3, "a failure still says why on stderr");
    assert!(!output.stderr.is_empty());
}

#[test]
fn reexecute_says_on_stderr_that_the_policy_is_not_re_executed_and_quiet_says_nothing() {
    let case = Case::vector("R-001");
    let dir = scratch("reexecute-notice");
    let policy = dir.join("policy.json");
    let engine = dir.join("engine.wasm");
    fs::write(&policy, b"{\"policy\":1}").expect("write");
    fs::write(&engine, b"\0asm").expect("write");
    let flags = [
        OsStr::new("--policy"),
        policy.as_os_str(),
        OsStr::new("--engine"),
        engine.as_os_str(),
        OsStr::new("--reexecute"),
    ];
    let mut args = case.args();
    args.extend(flags.iter().map(OsString::from));
    let noisy = run(&args);
    assert_eq!(code(&noisy), 2, "{}", stderr(&noisy));
    let notice = stderr(&noisy);
    assert!(
        notice.starts_with("glemo-verify: --reexecute: ") && notice.ends_with("unsupported\n"),
        "{notice}"
    );
    assert!(notice.contains("not available in this version"), "{notice}");
    assert!(!noisy.stdout.is_empty());

    args.push("--quiet".into());
    let quiet = run(&args);
    assert_eq!(code(&quiet), 2, "{}", stderr(&quiet));
    assert!(quiet.stderr.is_empty(), "{}", stderr(&quiet));
    assert!(quiet.stdout.is_empty());
}

#[test]
fn the_audience_flag_changes_the_verdict_of_a_receipt_bound_to_a_holder_key() {
    let bound = vectors().join("TV-P/P-011");
    let audience = vectors().join("TV-P/P-012");
    for dir in [&bound, &audience] {
        assert!(dir.is_dir(), "{} is a vector", dir.display());
    }
    assert_eq!(
        fs::read(bound.join("input/receipt.json")).expect("receipt"),
        fs::read(audience.join("input/receipt.json")).expect("receipt"),
        "the two vectors are one receipt"
    );
    let claims: Value = {
        let receipt: Value =
            serde_json::from_slice(&fs::read(bound.join("input/receipt.json")).expect("receipt"))
                .expect("JSON");
        let payload =
            base64url::decode(receipt["payload"].as_str().expect("payload")).expect("b64");
        serde_json::from_slice(&payload).expect("claims")
    };
    assert!(
        claims["cnf"]["jkt"].is_string(),
        "the receipt is bound to a holder key"
    );

    let case = Case::new(bound.clone());
    assert!(!case.i_am_audience);
    let without = run(case.args());
    assert_eq!(code(&without), 1, "{}", stderr(&without));
    assert_eq!(code(&without), expected_exit(&bound));
    let report: Value = serde_json::from_str(&stdout(&without)).expect("a JSON report");
    assert_eq!(report["result"], "invalid");
    let key_binding = report["checks"]
        .as_array()
        .expect("checks")
        .iter()
        .find(|check| check["id"] == "key_binding")
        .expect("the key binding check");
    assert_eq!(key_binding["code"], "E_KB_REQUIRED");
    assert_eq!(
        without.stdout,
        fs::read(bound.join("expected/report.json")).expect("a frozen report")
    );

    let with_flag = run(with(&case, &["--i-am-audience"]));
    assert_eq!(code(&with_flag), 0, "{}", stderr(&with_flag));
    let report: Value = serde_json::from_str(&stdout(&with_flag)).expect("a JSON report");
    assert_eq!(report["result"], "valid");
    assert_eq!(
        with_flag.stdout,
        fs::read(audience.join("expected/report.json")).expect("a frozen report")
    );
    assert_eq!(code(&with_flag), expected_exit(&audience));

    let case = Case::new(audience);
    assert!(
        case.i_am_audience,
        "the vector says that the verifier is the audience"
    );
    let output = run(case.args());
    assert_eq!(output.stdout, with_flag.stdout);
    let core = case.core(&case.bundle(), None, |_, _| {});
    assert_eq!(stdout(&output), core.to_json());
}

fn kb_jwt_of(case: &Case) -> Option<String> {
    let receipt: Value =
        serde_json::from_slice(&fs::read(case.input("receipt.json")).expect("receipt"))
            .expect("JSON");
    receipt["signatures"][0]["header"]["kb_jwt"]
        .as_str()
        .map(str::to_owned)
}

#[test]
fn every_presentation_vector_has_the_exit_code_it_expects_and_the_frozen_report() {
    let dirs = vector_dirs("TV-P");
    assert_eq!(dirs.len(), 13);
    let expected = [
        ("P-001", 0),
        ("P-002", 0),
        ("P-003", 1),
        ("P-004", 1),
        ("P-005", 1),
        ("P-006", 0),
        ("P-007", 0),
        ("P-008", 1),
        ("P-009", 1),
        ("P-010", 1),
        ("P-011", 1),
        ("P-012", 0),
        ("P-013", 0),
    ];
    for (dir, (id, exit)) in dirs.iter().zip(expected) {
        assert_eq!(dir.file_name().and_then(|name| name.to_str()), Some(id));
        let case = Case::new(dir.clone());
        assert_eq!(expected_exit(dir), exit, "{id}");
        let frozen = fs::read(dir.join("expected/report.json")).expect("a frozen report");

        let core = case.report();
        assert_eq!(
            core.to_json().as_bytes(),
            frozen.as_slice(),
            "{id}: the library"
        );
        assert_eq!(i32::from(core.exit_code()), exit, "{id}: the library");

        let mut args = case.args();
        if let Some(token) = kb_jwt_of(&case) {
            let file = scratch(&format!("presentation-{id}")).join("kb.jwt");
            fs::write(&file, token).expect("write");
            args.extend([
                "--kb-jwt".into(),
                file.into(),
                "--aud".into(),
                case.expected_aud.clone().expect("expected_aud").into(),
                "--nonce".into(),
                case.expected_nonce.clone().expect("expected_nonce").into(),
            ]);
        }
        let output = run(args);
        assert_eq!(code(&output), exit, "{id}: {}", stderr(&output));
        assert_eq!(output.stdout, frozen, "{id}: the command line");
    }
}

#[test]
fn the_key_binding_vectors_ask_for_an_audience_and_a_nonce_and_the_others_do_not() {
    for id in ["P-007", "P-008", "P-009", "P-010"] {
        let case = Case::presentation(id);
        assert!(case.expected_aud.is_some(), "{id}");
        assert!(case.expected_nonce.is_some(), "{id}");
        assert!(kb_jwt_of(&case).is_some(), "{id} carries its kb_jwt");
    }
    for id in [
        "P-001", "P-002", "P-003", "P-004", "P-005", "P-006", "P-011", "P-012", "P-013",
    ] {
        let case = Case::presentation(id);
        assert!(case.expected_aud.is_none(), "{id}");
        assert!(case.expected_nonce.is_none(), "{id}");
        assert!(kb_jwt_of(&case).is_none(), "{id}");
    }
}

#[test]
fn vectors_run_applies_the_expected_audience_and_nonce_and_still_refuses_unknown_options() {
    let corpus = corrupted("kb-options");
    let options = |id: &str| corpus.join("TV-P").join(id).join("input/options.json");
    let text = |id: &str| -> Value {
        serde_json::from_slice(&fs::read(options(id)).expect("options")).expect("JSON")
    };

    let mut changed = text("P-007");
    changed["expected_aud"] = "https://other.example".into();
    fs::write(options("P-007"), changed.to_string()).expect("write");

    let mut unknown = text("P-009");
    unknown["expected_audience"] = "https://bank.example".into();
    fs::write(options("P-009"), unknown.to_string()).expect("write");

    let mut mistyped = text("P-008");
    mistyped["expected_nonce"] = 1.into();
    fs::write(options("P-008"), mistyped.to_string()).expect("write");

    let mut mistyped = text("P-010");
    mistyped["expected_aud"] = true.into();
    fs::write(options("P-010"), mistyped.to_string()).expect("write");

    let output = run_corpus(&corpus, "TV-P-*");
    assert_eq!(code(&output), 1, "{}", stdout(&output));
    let shown = stdout(&output);
    assert!(
        shown.contains("FAIL TV-P-007: the report differs"),
        "{shown}"
    );
    assert!(
        shown.contains("FAIL TV-P-009: unknown option expected_audience"),
        "{shown}"
    );
    assert!(
        shown.contains("FAIL TV-P-008: option expected_nonce is not "),
        "{shown}"
    );
    assert!(
        shown.contains("FAIL TV-P-010: option expected_aud is not "),
        "{shown}"
    );
    assert!(shown.contains("ok TV-P-001"), "{shown}");
    assert!(shown.ends_with("9 passed, 4 failed\n"), "{shown}");
}

/// What section 6.6 of the profile and the rules of this corpus give each vector of TV-S: the exit code, the result,
/// the first fatal code, the warning codes that the report carries besides `W_STATUS_UNKNOWN` and
/// `W_INCLUSION_UNKNOWN`, and the state it reads.
type Status<'a> = (
    &'a str,
    i32,
    &'a str,
    Option<&'a str>,
    &'a [&'a str],
    Option<&'a str>,
);

const STATUS_VECTORS: [Status; 26] = [
    ("S-001", 0, "valid", None, &[], Some("valid")),
    (
        "S-002",
        1,
        "invalid",
        Some("E_STATUS_INVALID"),
        &[],
        Some("invalid"),
    ),
    (
        "S-003",
        1,
        "invalid",
        Some("E_STATUS_SUSPENDED"),
        &[],
        Some("suspended"),
    ),
    (
        "S-004",
        0,
        "valid",
        None,
        &["W_STATUS_SUSPENDED"],
        Some("suspended"),
    ),
    (
        "S-005",
        1,
        "invalid",
        Some("E_STATUS_CONSUMED"),
        &[],
        Some("consumed"),
    ),
    (
        "S-006",
        0,
        "valid",
        None,
        &["W_STATUS_STALE"],
        Some("valid"),
    ),
    (
        "S-007",
        2,
        "indeterminate",
        None,
        &["W_STATUS_STALE"],
        Some("unknown"),
    ),
    ("S-008", 1, "invalid", Some("E_STATUS_TOKEN"), &[], None),
    (
        "S-009",
        0,
        "valid",
        None,
        &["W_STATUS_CLASSICAL_ONLY"],
        Some("valid"),
    ),
    ("S-010", 1, "invalid", Some("E_STATUS_TOKEN"), &[], None),
    ("S-011", 1, "invalid", Some("E_STATUS_TOKEN"), &[], None),
    ("S-012", 1, "invalid", Some("E_STATUS_TOKEN"), &[], None),
    ("S-013", 1, "invalid", Some("E_STATUS_TOKEN"), &[], None),
    ("S-014", 1, "invalid", Some("E_STATUS_TOKEN"), &[], None),
    (
        "S-015",
        1,
        "invalid",
        Some("E_STATUS_INVALID"),
        &[],
        Some("invalid"),
    ),
    (
        "S-016",
        1,
        "invalid",
        Some("E_STATUS_CONSUMED"),
        &[],
        Some("consumed"),
    ),
    ("S-017", 1, "invalid", Some("E_STATUS_TOKEN"), &[], None),
    (
        "S-018",
        0,
        "valid",
        None,
        &["W_STATUS_STALE"],
        Some("valid"),
    ),
    (
        "S-019",
        1,
        "invalid",
        Some("E_STATUS_INVALID"),
        &["W_STATUS_STALE"],
        Some("invalid"),
    ),
    ("S-020", 1, "invalid", Some("E_STATUS_TOKEN"), &[], None),
    ("S-021", 0, "valid", None, &[], Some("unknown")),
    (
        "S-022",
        0,
        "valid",
        None,
        &["W_STATUS_STALE"],
        Some("valid"),
    ),
    ("S-023", 1, "invalid", Some("E_STATUS_TOKEN"), &[], None),
    ("S-024", 1, "invalid", Some("E_STATUS_TOKEN"), &[], None),
    ("S-025", 1, "invalid", Some("E_STATUS_TOKEN"), &[], None),
    ("S-026", 1, "invalid", Some("E_STATUS_TOKEN"), &[], None),
];

#[test]
fn every_status_vector_has_the_exit_code_it_expects_and_the_frozen_report() {
    let dirs = vector_dirs("TV-S");
    assert_eq!(dirs.len(), 26);
    for (dir, (id, exit, result, fatal, warnings, state)) in dirs.iter().zip(STATUS_VECTORS) {
        assert_eq!(dir.file_name().and_then(|name| name.to_str()), Some(id));
        let case = Case::status(id);
        assert_eq!(expected_exit(dir), exit, "{id}");
        let frozen = fs::read(dir.join("expected/report.json")).expect("a frozen report");

        let core = case.report();
        assert_eq!(
            core.to_json().as_bytes(),
            frozen.as_slice(),
            "{id}: the library"
        );
        assert_eq!(i32::from(core.exit_code()), exit, "{id}: the library");

        let report: Value = serde_json::from_slice(&frozen).expect("JSON");
        assert_eq!(report["result"], result, "{id}");
        let checks = report["checks"].as_array().expect("checks");
        let first_fatal = checks
            .iter()
            .find(|check| check["status"] == "fail")
            .and_then(|check| check["code"].as_str());
        assert_eq!(first_fatal, fatal, "{id}");
        let mut warned: Vec<&str> = checks
            .iter()
            .filter(|check| check["status"] == "warn")
            .filter_map(|check| check["code"].as_str())
            .collect();
        warned.sort_unstable();
        assert_eq!(warned, warnings, "{id}");
        assert_eq!(report["status"]["state"].as_str(), state, "{id}");
        assert_eq!(report["status"].is_null(), state.is_none(), "{id}");
        assert_eq!(
            report["status"]["as_of"].is_null(),
            state.is_none_or(|state| state == "unknown"),
            "{id}: as_of is the date of the list whenever a state was read, and null when none was"
        );

        let output = run(case.args());
        assert_eq!(code(&output), exit, "{id}: {}", stderr(&output));
        assert_eq!(output.stdout, frozen, "{id}: the command line");
    }
}

#[test]
fn the_status_vectors_read_the_state_as_of_the_date_of_the_list() {
    for id in [
        "S-001", "S-002", "S-003", "S-004", "S-005", "S-006", "S-009", "S-015", "S-016", "S-018",
        "S-019", "S-022",
    ] {
        let dir = vectors().join("TV-S").join(id);
        let report: Value =
            serde_json::from_slice(&fs::read(dir.join("expected/report.json")).expect("report"))
                .expect("JSON");
        let list = status_list_claims(&dir);
        assert_eq!(
            report["status"]["as_of"], list["iat"],
            "{id}: as_of is the iat of the list"
        );
        assert_eq!(report["status"]["uri"], list["sub"], "{id}");
        let receipt = receipt_claims(&dir);
        assert_eq!(
            report["status"]["idx"], receipt["status"]["status_list"]["idx"],
            "{id}"
        );
        assert_eq!(
            report["status"]["uri"], receipt["status"]["status_list"]["uri"],
            "{id}"
        );
    }
}

fn payload_of(text: &str) -> Value {
    serde_json::from_slice(&base64url::decode(text).expect("base64url")).expect("JSON")
}

fn status_list_claims(dir: &Path) -> Value {
    let input = dir.join("input");
    if let Ok(general) = fs::read(input.join("status-list.json")) {
        let object: Value = serde_json::from_slice(&general).expect("JSON");
        payload_of(object["payload"].as_str().expect("a payload"))
    } else {
        let compact = text(&input.join("status-list.jwt"));
        payload_of(compact.split('.').nth(1).expect("a payload"))
    }
}

fn receipt_claims(dir: &Path) -> Value {
    let object: Value =
        serde_json::from_slice(&fs::read(dir.join("input/receipt.json")).expect("receipt"))
            .expect("JSON");
    payload_of(object["payload"].as_str().expect("a payload"))
}

#[test]
fn the_status_vectors_carry_the_list_in_the_form_they_name() {
    for (id, general) in [
        ("S-001", true),
        ("S-002", true),
        ("S-003", true),
        ("S-004", true),
        ("S-005", true),
        ("S-006", true),
        ("S-007", true),
        ("S-008", true),
        ("S-009", false),
        ("S-010", true),
        ("S-011", true),
        ("S-012", true),
        ("S-013", true),
        ("S-014", true),
        ("S-015", true),
        ("S-016", true),
        ("S-017", false),
        ("S-018", true),
        ("S-019", true),
        ("S-020", true),
        ("S-021", true),
        ("S-022", true),
        ("S-023", true),
        ("S-024", true),
        ("S-025", true),
        ("S-026", true),
    ] {
        let input = vectors().join("TV-S").join(id).join("input");
        assert_eq!(input.join("status-list.json").exists(), general, "{id}");
        assert_eq!(input.join("status-list.jwt").exists(), !general, "{id}");
    }
    for (id, key, value) in [
        ("S-004", "accept_suspended", Value::Bool(true)),
        ("S-007", "require_status", Value::Bool(true)),
        ("S-015", "accept_suspended", Value::Bool(true)),
        ("S-016", "accept_suspended", Value::Bool(true)),
        ("S-018", "status_max_age", Value::from(900)),
        ("S-022", "historical", Value::Bool(true)),
    ] {
        let options: Value = serde_json::from_slice(
            &fs::read(vectors().join("TV-S").join(id).join("input/options.json")).expect("options"),
        )
        .expect("JSON");
        assert_eq!(options[key], value, "{id}");
    }
    let options: Value = serde_json::from_slice(
        &fs::read(vectors().join("TV-S/S-001/input/options.json")).expect("options"),
    )
    .expect("JSON");
    for key in ["accept_suspended", "require_status", "status_max_age"] {
        assert!(options.get(key).is_none(), "S-001 sets no {key}");
    }
}

#[test]
fn vectors_run_applies_the_status_options_and_still_refuses_unknown_ones() {
    let corpus = corrupted("status-options");
    let options = |id: &str| corpus.join("TV-S").join(id).join("input/options.json");
    let read = |id: &str| -> Value {
        serde_json::from_slice(&fs::read(options(id)).expect("options")).expect("JSON")
    };

    let mut declined = read("S-004");
    declined["accept_suspended"] = false.into();
    fs::write(options("S-004"), declined.to_string()).expect("write");

    let mut capped = read("S-001");
    capped["status_max_age"] = 60.into();
    fs::write(options("S-001"), capped.to_string()).expect("write");

    let mut lifted = read("S-006");
    lifted["status_max_age"] = 86_400.into();
    fs::write(options("S-006"), lifted.to_string()).expect("write");

    let mut unknown = read("S-002");
    unknown["accept_suspend"] = true.into();
    fs::write(options("S-002"), unknown.to_string()).expect("write");

    let mut mistyped = read("S-003");
    mistyped["accept_suspended"] = "yes".into();
    fs::write(options("S-003"), mistyped.to_string()).expect("write");

    let mut mistyped = read("S-005");
    mistyped["status_max_age"] = "soon".into();
    fs::write(options("S-005"), mistyped.to_string()).expect("write");

    let mut mistyped = read("S-007");
    mistyped["require_status"] = 1.into();
    fs::write(options("S-007"), mistyped.to_string()).expect("write");

    fs::write(corpus.join("TV-S/S-008/input/status-list.bin"), "a list").expect("write");
    fs::remove_file(corpus.join("TV-S/S-010/input/status-list.json")).expect("remove");

    let output = run_corpus(&corpus, "TV-S-*");
    assert_eq!(code(&output), 1, "{}", stdout(&output));
    let shown = stdout(&output);
    for line in [
        "FAIL TV-S-004: the report differs",
        "FAIL TV-S-001: the report differs",
        "FAIL TV-S-006: the report differs",
        "FAIL TV-S-002: unknown option accept_suspend",
        "FAIL TV-S-003: option accept_suspended is not true or false",
        "FAIL TV-S-005: option status_max_age is not a natural number",
        "FAIL TV-S-007: option require_status is not true or false",
        "FAIL TV-S-008: unknown input file status-list.bin",
        "FAIL TV-S-010: the report differs",
    ] {
        assert!(shown.contains(line), "{line}: {shown}");
    }
    assert!(shown.contains("ok TV-S-009"), "{shown}");
    assert!(shown.ends_with("17 passed, 9 failed\n"), "{shown}");
}

#[test]
fn vectors_run_refuses_a_manifest_that_lists_an_unknown_expectation_and_checks_the_result_it_lists()
{
    let corpus = corrupted("manifest-expectation");
    let path = corpus.join("MANIFEST.json");
    let manifest = fs::read_to_string(&path).expect("the manifest");
    let listed = "\"result\": \"indeterminate\"";
    assert_eq!(
        manifest.matches(listed).count(),
        1,
        "S-007 is the one indeterminate vector"
    );

    fs::write(&path, manifest.replace(listed, "\"result\": \"perhaps\"")).expect("write");
    let output = run_corpus(&corpus, "TV-S-*");
    assert_eq!(code(&output), 3, "{}", stdout(&output));
    assert!(stdout(&output).is_empty(), "{}", stdout(&output));
    assert!(stderr(&output).contains("perhaps"), "{}", stderr(&output));

    fs::write(&path, manifest.replace(listed, "\"result\": \"valid\"")).expect("write");
    let output = run_corpus(&corpus, "TV-S-*");
    assert_eq!(code(&output), 1, "{}", stdout(&output));
    assert!(
        stdout(&output)
            .contains("FAIL TV-S-007: the result is indeterminate, the manifest says valid"),
        "{}",
        stdout(&output)
    );
    assert!(
        stdout(&output).ends_with("25 passed, 1 failed\n"),
        "{}",
        stdout(&output)
    );
}

fn manifest_with_result(corpus: &Path, id: &str, result: Option<&str>) {
    let path = corpus.join("MANIFEST.json");
    let mut manifest: Value =
        serde_json::from_str(&fs::read_to_string(&path).expect("the manifest")).expect("JSON");
    let entry = manifest["vectors"]
        .as_array_mut()
        .expect("the vectors")
        .iter_mut()
        .find(|entry| entry["id"] == id)
        .expect("the entry");
    match result {
        Some(result) => entry["result"] = result.into(),
        None => {
            entry.as_object_mut().expect("an object").remove("result");
        }
    }
    fs::write(&path, manifest.to_string()).expect("write");
}

#[test]
fn vectors_run_refuses_a_manifest_entry_whose_result_is_missing_or_is_not_a_known_one() {
    let corpus = corrupted("manifest-result");
    for (result, message) in [
        (None, "S-001 lists no result"),
        (Some("maybe"), "S-001 lists the unknown result maybe"),
    ] {
        manifest_with_result(&corpus, "S-001", result);
        let output = run_corpus(&corpus, "TV-S-*");
        assert_eq!(code(&output), 3, "{result:?}: {}", stdout(&output));
        assert!(
            stdout(&output).is_empty(),
            "{result:?}: {}",
            stdout(&output)
        );
        let shown = stderr(&output);
        assert!(shown.contains("MANIFEST.json"), "{result:?}: {shown}");
        assert!(shown.contains(message), "{result:?}: {shown}");
    }
    manifest_with_result(&corpus, "S-001", Some("valid"));
    let output = run_corpus(&corpus, "TV-S-*");
    assert_eq!(code(&output), 0, "{}{}", stdout(&output), stderr(&output));
}

#[test]
fn vectors_run_refuses_a_vector_that_holds_two_status_list_tokens() {
    let corpus = corrupted("two-tokens");
    fs::copy(
        corpus.join("TV-S/S-009/input/status-list.jwt"),
        corpus.join("TV-S/S-001/input/status-list.jwt"),
    )
    .expect("copy");
    let output = run_corpus(&corpus, "TV-S-*");
    assert_eq!(code(&output), 3, "{}", stdout(&output));
    assert!(stdout(&output).is_empty(), "{}", stdout(&output));
    let shown = stderr(&output);
    assert!(
        shown.contains("input/status-list.json") && shown.contains("input/status-list.jwt"),
        "{shown}"
    );
    assert!(shown.contains("TV-S/S-001"), "{shown}");

    let alone = corrupted("one-token");
    fs::copy(
        alone.join("TV-S/S-009/input/status-list.jwt"),
        alone.join("TV-S/S-001/input/status-list.json"),
    )
    .expect("copy");
    let output = run_corpus(&alone, "TV-S-001");
    assert_eq!(code(&output), 1, "{}", stdout(&output));
    assert!(
        stdout(&output).contains("FAIL TV-S-001: "),
        "{}",
        stdout(&output)
    );
}

#[test]
fn the_binary_is_not_published_until_the_corpus_is_part_of_the_package() {
    let manifest = text(&PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("Cargo.toml"));
    assert!(
        manifest
            .lines()
            .any(|line| line.replace(' ', "") == "publish=false"),
        "{manifest}"
    );
}

#[test]
fn vectors_run_over_a_directory_that_is_not_a_corpus_is_an_input_error() {
    let dir = scratch("empty-corpus");
    let output = run_corpus(&dir, "*");
    assert_eq!(code(&output), 3, "{}", stderr(&output));
    let output = run_corpus(&dir.join("missing"), "*");
    assert_eq!(code(&output), 3, "{}", stderr(&output));
}

#[test]
fn version_flag_prints_the_version() {
    let output = run(["--version"]);
    assert_eq!(code(&output), 0);
    assert_eq!(
        stdout(&output).trim_end(),
        format!("glemo-verify {}", env!("CARGO_PKG_VERSION"))
    );
}

#[test]
fn help_lists_every_command_and_exits_zero() {
    let output = run(["--help"]);
    assert_eq!(code(&output), 0);
    assert!(output.stderr.is_empty());
    let help = stdout(&output);
    for word in ["Usage", "receipt", "status", "jcs", "trust", "vectors"] {
        assert!(help.contains(word), "{word}: {help}");
    }
    let output = run(["receipt", "--help"]);
    assert_eq!(code(&output), 0);
    let help = stdout(&output);
    for flag in [
        "--trust",
        "--trust-pin",
        "--now",
        "--skew",
        "--historical",
        "--strict-revocation",
        "--prev",
        "--format",
        "--disclosures",
        "--status-list",
        "--status-max-age",
        "--accept-suspended",
        "--checkpoint",
        "--inclusion",
        "--attestation",
        "--policy",
        "--engine",
        "--reexecute",
        "--nullifier-proof",
        "--kb-jwt",
        "--aud",
        "--nonce",
        "--require-inclusion",
        "--require-witnessed",
        "--require-status",
        "--i-am-audience",
        "--quiet",
        "--warnings-as-errors",
    ] {
        assert!(help.contains(flag), "{flag}: {help}");
    }
    assert!(help.contains("well-formed JSON"), "{help}");
    assert!(help.contains("any warning"), "{help}");
    assert!(
        !help.contains("--min-pq-from"),
        "--min-pq-from is not a flag of the profile"
    );
    assert!(stdout(&run(["--help"])).contains("well-formed JSON"));
}

fn sandbox() -> Option<Vec<&'static str>> {
    [vec!["unshare", "-n"], vec!["unshare", "-Urn"]]
        .into_iter()
        .find(|prefix| {
            Command::new(prefix[0])
                .args(&prefix[1..])
                .arg("true")
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .status()
                .is_ok_and(|status| status.success())
        })
}

fn sandboxed(prefix: &[&str]) -> Command {
    let mut command = Command::new(prefix[0]);
    command.args(&prefix[1..]);
    command
}

#[test]
fn no_network_syscalls() {
    let Some(prefix) = sandbox() else {
        assert!(
            std::env::var_os("GLEMO_ALLOW_MISSING_NETWORK_SANDBOX").is_some(),
            "no network namespace can be created (unshare -n, unshare -Urn): \
             the proof that the binary needs no network cannot run. A developer who accepts that \
             sets GLEMO_ALLOW_MISSING_NETWORK_SANDBOX; CI must not."
        );
        eprintln!("skipped on request: GLEMO_ALLOW_MISSING_NETWORK_SANDBOX is set");
        return;
    };
    let interfaces = sandboxed(&prefix)
        .args(["cat", "/proc/net/dev"])
        .output()
        .expect("the sandbox starts");
    let listing = String::from_utf8_lossy(&interfaces.stdout);
    let names: Vec<&str> = listing
        .lines()
        .skip(2)
        .filter_map(|line| line.split(':').next())
        .map(str::trim)
        .collect();
    assert!(
        names.iter().all(|name| *name == "lo"),
        "the namespace has no interface but loopback: {names:?}"
    );

    let case = Case::vector("R-001");
    let output = sandboxed(&prefix)
        .arg(env!("CARGO_BIN_EXE_glemo-verify"))
        .args(case.args())
        .output()
        .expect("the sandbox starts");
    assert_eq!(code(&output), 0, "{}", stderr(&output));
    assert_eq!(output.stdout, case.report().to_json().into_bytes());

    let output = sandboxed(&prefix)
        .arg(env!("CARGO_BIN_EXE_glemo-verify"))
        .args(["vectors", "run"])
        .output()
        .expect("the sandbox starts");
    assert_eq!(code(&output), 0, "{}", stderr(&output));
}

#[test]
fn no_networking_crate_is_in_the_dependency_tree() {
    let output = Command::new(env!("CARGO"))
        .args([
            "tree",
            "--package",
            "glemo-verify",
            "--edges",
            "normal,build",
            "--target",
            "all",
            "--prefix",
            "none",
            "--format",
            "{p}",
            "--locked",
            "--offline",
        ])
        .current_dir(env!("CARGO_MANIFEST_DIR"))
        .output()
        .expect("cargo starts");
    assert_eq!(code(&output), 0, "{}", stderr(&output));
    let tree = stdout(&output);
    let names: Vec<&str> = tree
        .lines()
        .filter_map(|line| line.split_whitespace().next())
        .collect();
    assert!(
        names.contains(&"clap"),
        "the tree is the one of the binary: {names:?}"
    );
    assert!(names.contains(&"glemo-verify-core"), "{names:?}");
    for banned in [
        "anstream",
        "anstyle-parse",
        "anstyle-query",
        "async-std",
        "attohttpc",
        "colorchoice",
        "is_terminal_polyfill",
        "strsim",
        "termcolor",
        "utf8parse",
        "curl",
        "curl-sys",
        "h2",
        "hickory-resolver",
        "http",
        "hyper",
        "hyper-util",
        "isahc",
        "mio",
        "minreq",
        "native-tls",
        "openssl",
        "openssl-sys",
        "reqwest",
        "rustls",
        "smol",
        "socket2",
        "surf",
        "tiny_http",
        "tokio",
        "tungstenite",
        "ureq",
        "url",
        "webpki",
    ] {
        assert!(
            !names.contains(&banned),
            "{banned} is in the dependency tree"
        );
    }
}

#[test]
fn no_networking_api_is_used_by_the_sources() {
    let mut sources = vec![PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("build.rs")];
    let mut pending = vec![PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("src")];
    while let Some(dir) = pending.pop() {
        for entry in fs::read_dir(&dir).expect("read_dir") {
            let path = entry.expect("entry").path();
            if path.is_dir() {
                pending.push(path);
            } else if path.extension().is_some_and(|extension| extension == "rs") {
                sources.push(path);
            }
        }
    }
    assert!(sources.len() >= 6, "the sources are found: {sources:?}");
    for source in sources {
        let contents = text(&source);
        for api in [
            "std::net",
            "TcpStream",
            "TcpListener",
            "UdpSocket",
            "ToSocketAddrs",
            "UnixStream",
            "UnixListener",
            "UnixDatagram",
            "libc::socket",
        ] {
            assert!(!contents.contains(api), "{} uses {api}", source.display());
        }
    }
}

#[test]
fn ci_provides_the_network_sandbox_and_never_skips_the_test() {
    let workflow =
        text(&PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../.github/workflows/ci.yml"));
    assert!(
        workflow.contains("kernel.apparmor_restrict_unprivileged_userns=0"),
        "the test job allows unprivileged user namespaces on ubuntu-24.04"
    );
    assert!(
        !workflow.contains("GLEMO_ALLOW_MISSING_NETWORK_SANDBOX"),
        "CI must not skip the no-network test"
    );
    let contributing =
        text(&PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../CONTRIBUTING.md"));
    assert!(contributing.contains("GLEMO_ALLOW_MISSING_NETWORK_SANDBOX"));
    assert!(contributing.contains("unshare -Urn"));
}

#[test]
fn the_network_test_never_calls_sudo() {
    let source = text(&PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/cli.rs"));
    let command = ["\"su", "do\""].concat();
    assert_eq!(
        source.matches(&command).count(),
        0,
        "tests never invoke sudo"
    );
}

#[test]
fn warnings_as_errors_turns_every_valid_receipt_of_this_version_into_exit_1_and_says_so() {
    let help = run(["receipt", "--help"]);
    assert_eq!(code(&help), 0);
    let help = stdout(&help);
    let flag = help
        .split("\n\n")
        .find(|paragraph| paragraph.contains("--warnings-as-errors"))
        .expect("the help of --warnings-as-errors");
    assert!(
        flag.contains("W_STATUS_UNKNOWN") && flag.contains("W_INCLUSION_UNKNOWN"),
        "{flag}"
    );
    let input = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../vectors/TV-R/R-001/input");
    let pin = fs::read_to_string(input.join("pin")).expect("the pin");
    let mut args: Vec<OsString> = vec![
        "receipt".into(),
        input.join("receipt.json").into(),
        "--trust".into(),
        input.join("trust.json").into(),
        "--trust-pin".into(),
        pin.trim_end().into(),
        "--now".into(),
        "1793534520".into(),
        "--quiet".into(),
    ];
    assert_eq!(code(&run(&args)), 0);
    args.push("--warnings-as-errors".into());
    assert_eq!(code(&run(&args)), 1);
}

const RECEIPT_IDX: u64 = 184_635;
const LIST_ENTRIES: u64 = 262_144;
const LIST_DATE: &str = "2026-11-01T14:00:00Z (1793541600)";

fn state_line(state: &str) -> String {
    format!("state: {state}, as of {LIST_DATE}")
}

fn status_args(case: &Case, idx: Option<u64>) -> Vec<OsString> {
    let mut args: Vec<OsString> = vec![
        "status".into(),
        case.status_list().expect("a status list").into(),
        "--trust".into(),
        case.input("trust.json").into(),
        "--trust-pin".into(),
        case.pin().into(),
        "--now".into(),
        case.now.to_string().into(),
        "--skew".into(),
        case.skew.to_string().into(),
    ];
    if let Some(idx) = idx {
        args.push("--idx".into());
        args.push(idx.to_string().into());
    }
    args
}

fn status_with(case: &Case, idx: Option<u64>, extra: &[&str]) -> Vec<OsString> {
    let mut args = status_args(case, idx);
    args.extend(extra.iter().map(OsString::from));
    args
}

fn status_core(case: &Case, idx: Option<u64>, edit: impl FnOnce(&mut VerifyOptions)) -> Report {
    let token = fs::read(case.status_list().expect("a status list")).expect("a token");
    let bundle = case.bundle();
    let mut options = case.options();
    options.require_status = false;
    edit(&mut options);
    verify_status_list_token(&token, &bundle, idx, &options)
}

fn json(output: &Output) -> Value {
    serde_json::from_str(&stdout(output))
        .unwrap_or_else(|_| panic!("a JSON report: {}{}", stdout(output), stderr(output)))
}

fn check_of<'a>(report: &'a Value, id: &str) -> &'a Value {
    report["checks"]
        .as_array()
        .expect("checks")
        .iter()
        .find(|check| check["id"] == id)
        .unwrap_or_else(|| panic!("no check {id}: {report}"))
}

fn check_ids(report: &Value) -> Vec<&str> {
    report["checks"]
        .as_array()
        .expect("checks")
        .iter()
        .map(|check| check["id"].as_str().expect("an id"))
        .collect()
}

fn fatal_of(report: &Value) -> &Value {
    report["checks"]
        .as_array()
        .expect("checks")
        .iter()
        .find(|check| check["status"] == "fail")
        .unwrap_or_else(|| panic!("no failed check: {report}"))
}

fn warned(report: &Value) -> Vec<&str> {
    report["checks"]
        .as_array()
        .expect("checks")
        .iter()
        .filter(|check| check["status"] == "warn")
        .filter_map(|check| check["code"].as_str())
        .collect()
}

fn assert_fails(what: &str, output: &Output, exit: i32, error: &str, detail: &str) {
    assert_eq!(
        code(output),
        exit,
        "{what}: {}{}",
        stdout(output),
        stderr(output)
    );
    let report = json(output);
    assert_eq!(report["result"], "invalid", "{what}");
    let failed = fatal_of(&report);
    assert_eq!(failed["code"], error, "{what}: {failed}");
    assert!(
        failed["detail"]
            .as_str()
            .expect("a detail")
            .contains(detail),
        "{what}: {failed}"
    );
}

fn tampered(case: &Case, name: &str, edit: impl FnOnce(&mut Value)) -> PathBuf {
    let mut token: Value = serde_json::from_slice(
        &fs::read(case.status_list().expect("a status list")).expect("a token"),
    )
    .expect("a General token");
    edit(&mut token);
    let path = scratch(name).join("status-list.json");
    fs::write(&path, token.to_string()).expect("write");
    path
}

fn with_list(case: &Case, list: &Path) -> Vec<OsString> {
    let mut args = status_args(case, Some(RECEIPT_IDX));
    args[1] = list.as_os_str().to_owned();
    args
}

#[test]
fn receipt_with_a_status_list_reads_the_state_and_says_the_date_it_is_of() {
    let case = Case::status("S-001");
    let output = run(with(&case, &["--format", "text"]));
    assert_eq!(code(&output), 0, "{}", stderr(&output));
    assert!(output.stderr.is_empty(), "{}", stderr(&output));
    let text = stdout(&output);
    let lines: Vec<&str> = text.lines().collect();
    assert_eq!(
        lines[lines.len() - 2],
        "state: valid, as of 2026-11-01T14:00:00Z (1793541600)"
    );
    assert_eq!(lines[lines.len() - 1], "result: valid");
    assert!(
        lines.contains(
            &"pass status: the entry reads VALID in the list issued at 1793541600: the state as of that date, not the state now"
        ),
        "{text}"
    );
    let output = run(case.args());
    let report = json(&output);
    assert_eq!(report["status"]["state"], "valid");
    assert_eq!(report["status"]["as_of"], 1_793_541_600);
    assert_eq!(report["status"]["idx"], RECEIPT_IDX);
}

#[test]
fn the_text_of_every_status_vector_says_the_date_of_the_state_it_reads_and_never_claims_the_present()
 {
    for (id, exit, result, _, _, state) in STATUS_VECTORS {
        let case = Case::status(id);
        let output = run(with(&case, &["--format", "text"]));
        assert_eq!(code(&output), exit, "{id}: {}", stderr(&output));
        let text = stdout(&output);
        let lines: Vec<&str> = text.lines().collect();
        assert_eq!(
            lines.last().copied(),
            Some(format!("result: {result}").as_str()),
            "{id}"
        );
        let states: Vec<&str> = lines
            .iter()
            .copied()
            .filter(|line| line.starts_with("state:"))
            .collect();
        match state {
            Some(state) if state != "unknown" => {
                assert_eq!(states, [state_line(state)], "{id}: {text}");
                assert_eq!(lines[lines.len() - 2], state_line(state), "{id}");
            }
            _ => assert!(
                states.is_empty(),
                "{id}: a state that was not read has no date: {text}"
            ),
        }
        for claim in [
            "currently",
            "at present",
            "still valid",
            "not revoked",
            "valid now",
            "is valid today",
        ] {
            assert!(!text.contains(claim), "{id}: `{claim}` in {text}");
        }
        assert!(
            states.iter().all(|line| !line.contains("now")),
            "{id}: {states:?}"
        );
    }
    let case = Case::vector("R-001");
    let output = run(with(&case, &["--format", "text"]));
    assert!(
        !stdout(&output)
            .lines()
            .any(|line| line.starts_with("state:")),
        "a receipt with no status list has no state to date"
    );
}

#[test]
fn a_status_list_is_accepted_in_both_forms_whatever_surrounds_the_compact_one() {
    let dir = scratch("compact-whitespace");
    let case = Case::status("S-009");
    let list = fs::read_to_string(case.status_list().expect("a list")).expect("a compact token");
    let expected = run(case.args());
    assert_eq!(code(&expected), 0, "{}", stderr(&expected));
    let report = json(&expected);
    assert_eq!(warned(&report), ["W_STATUS_CLASSICAL_ONLY"]);
    for (name, text) in [
        ("newline", format!("{}\n", list.trim())),
        ("padded", format!("\n  {}\r\n\n", list.trim())),
    ] {
        let path = dir.join(name);
        fs::write(&path, text).expect("write");
        let mut args = case.args();
        let at = args
            .iter()
            .position(|arg| arg == "--status-list")
            .expect("the flag");
        args[at + 1] = path.into_os_string();
        let output = run(&args);
        assert_eq!(code(&output), 0, "{name}: {}", stderr(&output));
        assert_eq!(output.stdout, expected.stdout, "{name}");
    }
    let general = Case::status("S-001");
    let output = run(general.args());
    assert_eq!(code(&output), 0);
    assert!(warned(&json(&output)).is_empty());
}

#[test]
fn accept_suspended_accepts_a_suspension_with_a_warning_and_nothing_else() {
    let case = Case::status("S-003");
    let without = run(case.args());
    assert_fails(
        "a suspension",
        &without,
        1,
        "E_STATUS_SUSPENDED",
        "the entry reads SUSPENDED in the list issued at 1793541600",
    );
    assert_eq!(json(&without)["status"]["state"], "suspended");

    let accepted = run(with(&case, &["--accept-suspended"]));
    assert_eq!(code(&accepted), 0, "{}", stderr(&accepted));
    let report = json(&accepted);
    assert_eq!(report["result"], "valid");
    let status = check_of(&report, "status");
    assert_eq!(status["status"], "warn");
    assert_eq!(status["code"], "W_STATUS_SUSPENDED");
    assert_eq!(report["status"]["state"], "suspended");
    assert_eq!(report["status"]["as_of"], 1_793_541_600);
    let bundle = case.bundle();
    let token = fs::read(case.status_list().expect("a list")).expect("a token");
    let expected = case.core(&bundle, None, |inputs, options| {
        options.accept_suspended = true;
        inputs.status_list_token = Some(&token);
    });
    assert_eq!(stdout(&accepted), expected.to_json());

    for (id, error, name) in [
        ("S-002", "E_STATUS_INVALID", "INVALID"),
        ("S-005", "E_STATUS_CONSUMED", "CONSUMED"),
    ] {
        let case = Case::status(id);
        let output = run(with(&case, &["--accept-suspended"]));
        assert_fails(
            id,
            &output,
            1,
            error,
            &format!("the entry reads {name} in the list issued at 1793541600"),
        );
        assert_eq!(output.stdout, run(case.args()).stdout, "{id}: no effect");
    }

    let case = Case::status("S-001");
    let output = run(with(&case, &["--accept-suspended"]));
    assert_eq!(code(&output), 0);
    assert_eq!(
        output.stdout,
        run(case.args()).stdout,
        "a valid entry: no effect"
    );
}

#[test]
fn status_max_age_replaces_the_ttl_of_the_list_in_both_directions() {
    let case = Case::status("S-001");
    assert_eq!(case.now - 1_793_541_600, 1800);
    let fresh = run(case.args());
    assert!(
        warned(&json(&fresh)).is_empty(),
        "the ttl of 3600 allows 1800"
    );

    let stale = run(with(&case, &["--status-max-age", "1799"]));
    assert_eq!(code(&stale), 0, "{}", stderr(&stale));
    let report = json(&stale);
    assert_eq!(warned(&report), ["W_STATUS_STALE"]);
    let freshness = check_of(&report, "status_freshness");
    assert_eq!(freshness["code"], "W_STATUS_STALE");
    assert_eq!(
        freshness["detail"],
        "the list is 1800 seconds old and status_max_age allows 1799"
    );
    assert_eq!(
        report["status"]["state"], "valid",
        "a stale list is still read"
    );
    assert_eq!(report["status"]["as_of"], 1_793_541_600);

    let exact = run(with(&case, &["--status-max-age", "1800"]));
    assert_eq!(code(&exact), 0);
    assert!(
        warned(&json(&exact)).is_empty(),
        "stale one second later, not at 1800"
    );

    let old = Case::status("S-006");
    let by_ttl = json(&run(old.args()));
    assert_eq!(
        check_of(&by_ttl, "status_freshness")["detail"],
        "the list is 7200 seconds old and the ttl of the token allows 3600"
    );
    let larger = run(with(&old, &["--status-max-age", "7200"]));
    assert_eq!(code(&larger), 0);
    assert!(
        warned(&json(&larger)).is_empty(),
        "a larger age than the ttl"
    );
    let smaller = run(with(&old, &["--status-max-age", "7199"]));
    let report = json(&smaller);
    assert_eq!(warned(&report), ["W_STATUS_STALE"]);
    assert_eq!(
        check_of(&report, "status_freshness")["detail"],
        "the list is 7200 seconds old and status_max_age allows 7199"
    );

    let zero = run(with(&case, &["--status-max-age", "0"]));
    assert_eq!(warned(&json(&zero)), ["W_STATUS_STALE"]);
}

#[test]
fn an_expired_list_with_require_status_is_indeterminate_and_without_it_the_state_stays_unknown() {
    let case = Case::status("S-007");
    let output = run(case.args());
    assert_eq!(code(&output), 2, "{}", stderr(&output));
    let report = json(&output);
    assert_eq!(report["result"], "indeterminate");
    assert_eq!(report["status"]["state"], "unknown");
    assert!(report["status"]["as_of"].is_null());
    let status = check_of(&report, "status");
    assert_eq!(status["status"], "skipped");
    assert_eq!(status["code"], "W_STATUS_UNKNOWN");
    assert_eq!(
        status["detail"],
        "the list has expired, so it says nothing of the state now"
    );
    let freshness = check_of(&report, "status_freshness");
    assert_eq!(freshness["code"], "W_STATUS_STALE");
    assert!(
        freshness["detail"]
            .as_str()
            .expect("a detail")
            .contains("the token expired at 1793628000"),
        "{freshness}"
    );

    let mut args = case.args();
    args.retain(|arg| arg != "--require-status");
    let output = run(&args);
    assert_eq!(code(&output), 0, "{}", stderr(&output));
    let report = json(&output);
    assert_eq!(report["result"], "valid");
    assert_eq!(warned(&report), ["W_STATUS_STALE"]);
    assert_eq!(check_of(&report, "status")["code"], "W_STATUS_UNKNOWN");
    assert_eq!(report["status"]["state"], "unknown");
}

fn index_of_each_state() -> [(u64, &'static str, &'static str, i32); 4] {
    [
        (0, "E_STATUS_INVALID", "INVALID", 1),
        (1, "E_STATUS_SUSPENDED", "SUSPENDED", 1),
        (2, "E_STATUS_CONSUMED", "CONSUMED", 1),
        (3, "E_STATUS_INVALID", "INVALID", 1),
    ]
}

#[test]
fn status_reads_the_state_of_the_entry_and_exits_with_the_verdict_of_that_state() {
    let table = [
        ("S-001", 0, "valid", None, "valid"),
        ("S-002", 1, "invalid", Some("E_STATUS_INVALID"), "invalid"),
        (
            "S-003",
            1,
            "invalid",
            Some("E_STATUS_SUSPENDED"),
            "suspended",
        ),
        ("S-005", 1, "invalid", Some("E_STATUS_CONSUMED"), "consumed"),
    ];
    for (id, exit, result, fatal, state) in table {
        let case = Case::status(id);
        let output = run(status_args(&case, Some(RECEIPT_IDX)));
        assert_eq!(
            code(&output),
            exit,
            "{id}: {}{}",
            stdout(&output),
            stderr(&output)
        );
        assert!(output.stderr.is_empty(), "{id}: {}", stderr(&output));
        let report = json(&output);
        assert_eq!(report["result"], result, "{id}");
        assert_eq!(
            report["checks"]
                .as_array()
                .expect("checks")
                .iter()
                .find(|check| check["status"] == "fail")
                .and_then(|check| check["code"].as_str()),
            fatal,
            "{id}"
        );
        assert_eq!(
            report["status"],
            serde_json::json!({
                "state": state,
                "as_of": 1_793_541_600_u64,
                "uri": "https://status.glemo.io/receipts/2026-11/07",
                "idx": RECEIPT_IDX,
            }),
            "{id}"
        );
        assert!(report["claims"].is_null(), "{id}");
        assert_eq!(
            output.stdout,
            status_core(&case, Some(RECEIPT_IDX), |_| {})
                .to_json()
                .into_bytes(),
            "{id}: the report of the library, unchanged"
        );
        let ids = check_ids(&report);
        assert_eq!(
            &ids[..3],
            ["trust_bundle", "status_token", "status"],
            "{id}"
        );
    }

    let case = Case::status("S-004");
    let output = run(status_with(
        &case,
        Some(RECEIPT_IDX),
        &["--accept-suspended"],
    ));
    assert_eq!(code(&output), 0, "{}", stderr(&output));
    let report = json(&output);
    assert_eq!(report["result"], "valid");
    assert_eq!(check_of(&report, "status")["code"], "W_STATUS_SUSPENDED");
    assert_eq!(report["status"]["state"], "suspended");
    let without = run(status_args(&case, Some(RECEIPT_IDX)));
    assert_fails(
        "S-004 without the flag",
        &without,
        1,
        "E_STATUS_SUSPENDED",
        "the entry reads SUSPENDED",
    );
    let consumed = Case::status("S-002");
    let output = run(status_with(
        &consumed,
        Some(RECEIPT_IDX),
        &["--accept-suspended"],
    ));
    assert_fails(
        "a revoked entry with --accept-suspended",
        &output,
        1,
        "E_STATUS_INVALID",
        "the entry reads INVALID in the list issued at 1793541600",
    );
}

#[test]
fn status_reads_any_entry_of_the_list_by_its_index() {
    let case = Case::status("S-001");
    for (idx, error, name, exit) in index_of_each_state() {
        let output = run(status_args(&case, Some(idx)));
        assert_fails(
            &format!("entry {idx}"),
            &output,
            exit,
            error,
            &format!("the entry reads {name} in the list issued at 1793541600"),
        );
        let report = json(&output);
        assert_eq!(report["status"]["idx"], idx);
        assert_eq!(report["status"]["state"], name.to_lowercase());
    }
    let last = run(status_args(&case, Some(LIST_ENTRIES - 1)));
    assert_fails(
        "the last entry",
        &last,
        1,
        "E_STATUS_INVALID",
        "the entry reads INVALID",
    );
    assert_eq!(json(&last)["status"]["idx"], LIST_ENTRIES - 1);
}

#[test]
fn an_index_beyond_the_list_is_a_token_error_and_no_statement_about_the_status() {
    let case = Case::status("S-001");
    for idx in [LIST_ENTRIES, LIST_ENTRIES + 1, u64::MAX] {
        let output = run(status_args(&case, Some(idx)));
        assert_fails(
            &format!("index {idx}"),
            &output,
            1,
            "E_STATUS_TOKEN",
            &format!("the index {idx} is beyond the {LIST_ENTRIES} entries of the list"),
        );
        let report = json(&output);
        assert!(report["status"].is_null(), "no state is claimed");
        assert!(report["claims"].is_null());
    }
}

#[test]
fn status_without_an_index_checks_only_the_token_and_reads_no_entry() {
    for id in ["S-001", "S-002", "S-003", "S-005"] {
        let case = Case::status(id);
        let output = run(status_args(&case, None));
        assert_eq!(
            code(&output),
            0,
            "{id}: {}{}",
            stdout(&output),
            stderr(&output)
        );
        let report = json(&output);
        assert_eq!(report["result"], "valid", "{id}");
        assert_eq!(check_ids(&report), ["trust_bundle", "status_token"], "{id}");
        assert_eq!(
            report["status"],
            serde_json::json!({
                "state": "unknown",
                "as_of": null,
                "uri": "https://status.glemo.io/receipts/2026-11/07",
                "idx": null,
            }),
            "{id}: the list is named and no entry is read"
        );
        assert_eq!(
            output.stdout,
            status_core(&case, None, |_| {}).to_json().into_bytes(),
            "{id}"
        );
    }
    let case = Case::status("S-009");
    let output = run(status_args(&case, None));
    assert_eq!(code(&output), 0);
    assert_eq!(warned(&json(&output)), ["W_STATUS_CLASSICAL_ONLY"]);
    let case = Case::status("S-010");
    let output = run(status_args(&case, None));
    assert_fails(
        "bits of 1",
        &output,
        1,
        "E_STATUS_TOKEN",
        "status list token status_list.bits is missing or is not 2",
    );
    let case = Case::status("S-008");
    let output = run(status_args(&case, None));
    assert_eq!(
        code(&output),
        0,
        "without a receipt there is no uri that the sub must equal"
    );
}

#[test]
fn status_on_a_stale_list_warns_and_on_an_expired_list_reads_no_state() {
    let stale = Case::status("S-006");
    let output = run(status_args(&stale, Some(RECEIPT_IDX)));
    assert_eq!(code(&output), 0, "{}", stderr(&output));
    let report = json(&output);
    assert_eq!(warned(&report), ["W_STATUS_STALE"]);
    assert_eq!(report["status"]["state"], "valid");
    assert_eq!(report["status"]["as_of"], 1_793_541_600);
    assert_eq!(
        check_of(&report, "status_freshness")["detail"],
        "the list is 7200 seconds old and the ttl of the token allows 3600"
    );
    let output = run(status_with(
        &stale,
        Some(RECEIPT_IDX),
        &["--status-max-age", "7200"],
    ));
    assert!(warned(&json(&output)).is_empty());
    let output = run(status_args(&stale, None));
    assert_eq!(code(&output), 0);
    assert_eq!(warned(&json(&output)), ["W_STATUS_STALE"]);

    let expired = Case::status("S-007");
    let output = run(status_args(&expired, Some(RECEIPT_IDX)));
    assert_eq!(code(&output), 2, "{}", stderr(&output));
    let report = json(&output);
    assert_eq!(report["result"], "indeterminate");
    assert_eq!(
        report["status"],
        serde_json::json!({
            "state": "unknown",
            "as_of": null,
            "uri": "https://status.glemo.io/receipts/2026-11/07",
            "idx": RECEIPT_IDX,
        }),
        "an expired list gives no state, and the report still names the list and the entry"
    );
    assert_eq!(warned(&report), ["W_STATUS_STALE"]);
    assert_eq!(check_of(&report, "status")["code"], "W_STATUS_UNKNOWN");
    assert_eq!(
        output.stdout,
        status_core(&expired, Some(RECEIPT_IDX), |_| {})
            .to_json()
            .into_bytes()
    );

    let output = run(status_args(&expired, None));
    assert_eq!(code(&output), 0, "the token alone is still a good token");
    let report = json(&output);
    assert_eq!(warned(&report), ["W_STATUS_STALE"]);
    assert_eq!(report["status"]["state"], "unknown");
    assert_eq!(
        report["status"]["uri"],
        "https://status.glemo.io/receipts/2026-11/07"
    );
    assert!(report["status"]["idx"].is_null());

    let output = run(status_with(&expired, Some(RECEIPT_IDX), &["--historical"]));
    assert_eq!(code(&output), 0, "{}", stderr(&output));
    let report = json(&output);
    assert_eq!(report["status"]["state"], "valid");
    assert_eq!(report["status"]["as_of"], 1_793_541_600);
    assert_eq!(warned(&report), ["W_STATUS_STALE"]);
}

#[test]
fn status_skew_decides_whether_a_list_from_the_future_is_one() {
    let case = Case::status("S-001");
    let early = (1_793_541_600_u64 - 600).to_string();
    let mut args = status_args(&case, Some(RECEIPT_IDX));
    let at = args.iter().position(|arg| arg == "--now").expect("--now");
    args[at + 1] = early.clone().into();
    let output = run(&args);
    assert_fails(
        "a list issued 600 seconds after the clock, with a skew of 300",
        &output,
        1,
        "E_STATUS_TOKEN",
        "iat is in the future beyond the skew",
    );
    let at = args.iter().position(|arg| arg == "--skew").expect("--skew");
    args[at + 1] = "600".into();
    let output = run(&args);
    assert_eq!(code(&output), 0, "{}", stderr(&output));
    assert_eq!(json(&output)["status"]["state"], "valid");
    args[at + 1] = "599".into();
    assert_eq!(code(&run(&args)), 1);
}

#[test]
fn status_refuses_a_token_that_does_not_verify_and_says_which_signature() {
    let case = Case::status("S-001");
    let flip = |text: &mut Value, index: usize| {
        let signature = text["signatures"][index]["signature"]
            .as_str()
            .expect("a signature")
            .to_owned();
        let first = if signature.starts_with('A') { 'B' } else { 'A' };
        text["signatures"][index]["signature"] = format!("{first}{}", &signature[1..]).into();
    };
    for (index, name) in [
        (0, "signature 0 (ES256) does not verify"),
        (1, "signature 1 (ML-DSA-65) does not verify"),
    ] {
        let path = tampered(&case, &format!("flip-{index}"), |token| flip(token, index));
        let output = run(with_list(&case, &path));
        assert_fails(name, &output, 1, "E_STATUS_TOKEN", name);
        assert!(json(&output)["status"].is_null());
        let mut args = with_list(&case, &path);
        args.retain(|arg| arg != "--idx" && arg != RECEIPT_IDX.to_string().as_str());
        assert_fails(
            &format!("{name}, no index"),
            &run(&args),
            1,
            "E_STATUS_TOKEN",
            name,
        );
    }
    let payload = tampered(&case, "payload", |token| {
        let text = token["payload"].as_str().expect("a payload").to_owned();
        let first = if text.starts_with('e') { 'f' } else { 'e' };
        token["payload"] = format!("{first}{}", &text[1..]).into();
    });
    let output = run(with_list(&case, &payload));
    assert_eq!(code(&output), 1, "{}", stdout(&output));
    assert_eq!(json(&output)["result"], "invalid");
    assert_eq!(fatal_of(&json(&output))["code"], "E_STATUS_TOKEN");

    let one_signature = tampered(&case, "one-signature", |token| {
        token["signatures"]
            .as_array_mut()
            .expect("signatures")
            .truncate(1);
    });
    let output = run(with_list(&case, &one_signature));
    assert_eq!(code(&output), 1, "{}", stdout(&output));
    assert_eq!(fatal_of(&json(&output))["code"], "E_STATUS_TOKEN");
}

#[test]
fn status_refuses_a_file_that_is_not_a_token_with_a_message_and_exit_1() {
    let case = Case::status("S-001");
    let dir = scratch("not-a-token");
    for (name, contents) in [
        ("text", "this is not a token".as_bytes().to_vec()),
        ("empty", Vec::new()),
        ("json", b"{\"payload\": 1}".to_vec()),
        ("array", b"[]".to_vec()),
        ("compact", b"a.b.c".to_vec()),
        ("binary", vec![0xff, 0xfe, 0x00, 0x01]),
        (
            "a receipt",
            fs::read(case.input("receipt.json")).expect("a receipt"),
        ),
    ] {
        let path = dir.join(name);
        fs::write(&path, contents).expect("write");
        for idx in [None, Some(RECEIPT_IDX)] {
            let mut args = status_args(&case, idx);
            args[1] = path.clone().into_os_string();
            let output = run(&args);
            assert_fails(
                name,
                &output,
                1,
                "E_STATUS_TOKEN",
                "not a well-formed status list token",
            );
            assert!(output.stderr.is_empty(), "{name}: {}", stderr(&output));
            let report = json(&output);
            assert!(report["status"].is_null(), "{name}");
            assert_eq!(
                check_ids(&report),
                ["trust_bundle", "status_token"],
                "{name}"
            );
        }
    }
}

#[test]
fn status_input_and_trust_errors_have_the_exit_codes_of_the_receipt_command() {
    let case = Case::status("S-001");
    let dir = scratch("status-inputs");
    let missing = dir.join("missing");

    let mut args = status_args(&case, Some(RECEIPT_IDX));
    args[1] = missing.clone().into_os_string();
    let output = run(&args);
    assert_eq!(code(&output), 3, "{}", stderr(&output));
    assert!(output.stdout.is_empty());
    assert!(
        stderr(&output).starts_with("glemo-verify: cannot read status list token "),
        "{}",
        stderr(&output)
    );
    assert!(stderr(&output).contains("missing"), "{}", stderr(&output));

    let mut args = status_args(&case, Some(RECEIPT_IDX));
    args[1] = dir.clone().into_os_string();
    let output = run(&args);
    assert_eq!(code(&output), 3, "{}", stderr(&output));
    assert!(
        stderr(&output).contains("not a regular file"),
        "{}",
        stderr(&output)
    );

    let large = dir.join("large");
    let file = fs::File::create(&large).expect("a file");
    file.set_len(MAX_INPUT_BYTES + 1).expect("a sparse file");
    let mut args = status_args(&case, Some(RECEIPT_IDX));
    args[1] = large.into_os_string();
    let output = run(&args);
    assert_eq!(code(&output), 3, "{}", stderr(&output));
    assert!(
        stderr(&output).contains("larger than"),
        "{}",
        stderr(&output)
    );

    let mut args = status_args(&case, Some(RECEIPT_IDX));
    args[3] = missing.into_os_string();
    let output = run(&args);
    assert_eq!(code(&output), 3, "{}", stderr(&output));
    assert!(
        stderr(&output).contains("cannot read trust bundle"),
        "{}",
        stderr(&output)
    );

    let garbage = dir.join("garbage.json");
    fs::write(&garbage, "this is not a trust bundle").expect("write");
    let mut args = status_args(&case, Some(RECEIPT_IDX));
    args[3] = garbage.into_os_string();
    let output = run(&args);
    assert_eq!(code(&output), 3, "{}", stderr(&output));
    assert!(
        stderr(&output).contains("not well-formed JSON"),
        "{}",
        stderr(&output)
    );

    let not_a_bundle = dir.join("not-a-bundle.json");
    fs::write(&not_a_bundle, "{\"payload\": 1}").expect("write");
    let mut args = status_args(&case, Some(RECEIPT_IDX));
    args[3] = not_a_bundle.into_os_string();
    let output = run(&args);
    assert_eq!(code(&output), 4, "{}", stderr(&output));
    assert!(output.stdout.is_empty());
    assert!(
        stderr(&output).contains("trust bundle not accepted"),
        "{}",
        stderr(&output)
    );
}

#[test]
fn status_without_a_pin_or_with_another_one_is_a_trust_error_as_it_is_for_a_receipt() {
    let case = Case::status("S-001");
    let receipt = run({
        let mut args = case.args();
        args.drain(4..6);
        args
    });
    assert_eq!(code(&receipt), 4);

    let mut args = status_args(&case, Some(RECEIPT_IDX));
    args.drain(4..6);
    let output = run(&args);
    assert_eq!(code(&output), 4, "{}", stderr(&output));
    assert!(output.stdout.is_empty());
    assert_eq!(
        stderr(&output),
        stderr(&receipt),
        "the same message as `receipt`"
    );
    assert!(
        stderr(&output).contains("--trust-pin"),
        "{}",
        stderr(&output)
    );

    let mut args = status_args(&case, Some(RECEIPT_IDX));
    args[5] = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA".into();
    let output = run(&args);
    assert_eq!(code(&output), 4, "{}", stderr(&output));
    assert!(output.stdout.is_empty());
    assert!(
        stderr(&output).contains("E_KEY_UNKNOWN"),
        "{}",
        stderr(&output)
    );

    let mut args = status_args(&case, Some(RECEIPT_IDX));
    args[7] = "1900000000".into();
    let output = run(&args);
    assert_eq!(
        code(&output),
        4,
        "an expired bundle in operational mode: {}",
        stderr(&output)
    );
    let report = json(&output);
    assert_eq!(report["result"], "invalid");
    assert_eq!(check_of(&report, "trust_bundle")["code"], "E_TIME_EXP");
    args.push("--historical".into());
    let output = run(&args);
    assert_eq!(code(&output), 0, "{}", stderr(&output));
    let report = json(&output);
    assert_eq!(
        check_of(&report, "trust_bundle")["code"],
        "W_BUNDLE_EXPIRED"
    );
    assert_eq!(report["status"]["state"], "valid");
}

#[test]
fn status_usage_errors_are_exit_64_with_a_message_and_nothing_on_stdout() {
    let case = Case::status("S-001");
    let missing = "/nonexistent/status-list.json";
    let cases: Vec<(&str, Vec<OsString>, &str)> = vec![
        ("no list", vec!["status".into()], "<LIST>"),
        (
            "no trust bundle",
            vec!["status".into(), missing.into()],
            "--trust",
        ),
        (
            "an unknown flag",
            status_with(&case, None, &["--bogus"]),
            "--bogus",
        ),
        (
            "--require-status, which the index already asks",
            status_with(&case, Some(RECEIPT_IDX), &["--require-status"]),
            "--require-status",
        ),
        (
            "--strict-revocation, which a list has no use for",
            status_with(&case, None, &["--strict-revocation"]),
            "--strict-revocation",
        ),
        (
            "--status-list, which `status` takes as its argument",
            status_with(&case, None, &["--status-list", missing]),
            "--status-list",
        ),
        (
            "--online",
            status_with(&case, None, &["--online"]),
            "--online",
        ),
        (
            "--accept-suspended without an index",
            status_with(&case, None, &["--accept-suspended"]),
            "--idx",
        ),
        (
            "a second list",
            status_with(&case, None, &[missing]),
            "unexpected argument",
        ),
        (
            "an index that is not a number",
            status_with(&case, None, &["--idx", "first"]),
            "--idx",
        ),
        (
            "a negative index",
            status_with(&case, None, &["--idx", "-1"]),
            "unexpected argument '-1'",
        ),
        (
            "an index beyond 64 bits",
            status_with(&case, None, &["--idx", "18446744073709551616"]),
            "--idx",
        ),
        (
            "an empty index",
            status_with(&case, None, &["--idx", ""]),
            "--idx",
        ),
        (
            "an index twice",
            status_with(&case, Some(1), &["--idx", "2"]),
            "--idx",
        ),
        (
            "a flag without its value",
            status_with(&case, None, &["--idx"]),
            "--idx",
        ),
        (
            "a clock that is not a number",
            status_with(&case, None, &["--now", "yesterday"]),
            "--now",
        ),
        (
            "a negative skew",
            status_with(&case, None, &["--skew", "-1"]),
            "unexpected argument '-1'",
        ),
        (
            "a maximum age that is not a number",
            status_with(&case, None, &["--status-max-age", "soon"]),
            "--status-max-age",
        ),
        (
            "a negative maximum age",
            status_with(&case, None, &["--status-max-age", "-5"]),
            "unexpected argument '-5'",
        ),
        (
            "a pin that is not a hash",
            {
                let mut args = status_args(&case, None);
                args[5] = "not-a-pin".into();
                args
            },
            "--trust-pin",
        ),
        (
            "an unknown format",
            status_with(&case, None, &["--format", "xml"]),
            "expected json or text",
        ),
        (
            "the sarif format",
            status_with(&case, None, &["--format", "sarif"]),
            "not available",
        ),
    ];
    for (what, args, message) in cases {
        let output = run(&args);
        assert_eq!(code(&output), 64, "{what}: {}", stderr(&output));
        assert!(output.stdout.is_empty(), "{what}: nothing on stdout");
        assert!(
            stderr(&output).contains(message),
            "{what}: {}",
            stderr(&output)
        );
    }
}

#[test]
fn status_prints_text_quietly_or_as_an_error_on_a_warning_as_the_receipt_command_does() {
    let case = Case::status("S-001");
    let output = run(status_with(&case, Some(RECEIPT_IDX), &["--format", "text"]));
    assert_eq!(code(&output), 0, "{}", stderr(&output));
    assert_eq!(
        stdout(&output),
        "pass trust_bundle: the trust bundle is current\n\
         pass status_token: the status list token is signed by ES256 and ML-DSA-65 keys of a status list issuer\n\
         pass status: the entry reads VALID in the list issued at 1793541600: the state as of that date, not the state now\n\
         list: https://status.glemo.io/receipts/2026-11/07\n\
         state: entry 184635 is valid, as of 2026-11-01T14:00:00Z (1793541600)\n\
         result: valid\n"
    );
    let output = run(status_with(&case, None, &["--format", "text"]));
    assert_eq!(
        stdout(&output),
        "pass trust_bundle: the trust bundle is current\n\
         pass status_token: the status list token is signed by ES256 and ML-DSA-65 keys of a status list issuer\n\
         list: https://status.glemo.io/receipts/2026-11/07\n\
         state: no entry was read, because no --idx was given: only the token was checked\n\
         result: valid\n",
        "no entry was read, and the output says so"
    );
    let revoked = Case::status("S-002");
    let output = run(status_with(
        &revoked,
        Some(RECEIPT_IDX),
        &["--format", "text"],
    ));
    assert_eq!(code(&output), 1);
    assert!(
        stdout(&output).ends_with(&format!(
            "fail status E_STATUS_INVALID: the entry reads INVALID in the list issued at 1793541600\nlist: https://status.glemo.io/receipts/2026-11/07\nstate: entry 184635 is invalid, as of {LIST_DATE}\nresult: invalid\n"
        )),
        "{}",
        stdout(&output)
    );
    let output = run(status_with(&case, Some(RECEIPT_IDX), &["--format", "json"]));
    assert!(stdout(&output).starts_with("{\"result\":\"valid\""));

    for (id, extra, exit) in [
        ("S-001", vec!["--quiet"], 0),
        ("S-002", vec!["--quiet"], 1),
        ("S-007", vec!["--quiet"], 2),
        ("S-010", vec!["--quiet"], 1),
    ] {
        let case = Case::status(id);
        let output = run(status_with(&case, Some(RECEIPT_IDX), &extra));
        assert_eq!(code(&output), exit, "{id}");
        assert!(output.stdout.is_empty(), "{id}: --quiet prints no report");
        assert!(output.stderr.is_empty(), "{id}");
    }

    assert_eq!(
        code(&run(status_with(
            &case,
            Some(RECEIPT_IDX),
            &["--warnings-as-errors"]
        ))),
        0,
        "a fresh list carries no warning"
    );
    for (id, idx) in [
        ("S-006", Some(RECEIPT_IDX)),
        ("S-009", Some(RECEIPT_IDX)),
        ("S-006", None),
    ] {
        let case = Case::status(id);
        assert_eq!(code(&run(status_args(&case, idx))), 0, "{id}");
        assert_eq!(
            code(&run(status_with(&case, idx, &["--warnings-as-errors"]))),
            1,
            "{id}: a valid result with a warning exits 1"
        );
    }
    let case = Case::status("S-004");
    let args = status_with(&case, Some(RECEIPT_IDX), &["--accept-suspended"]);
    assert_eq!(code(&run(&args)), 0);
    let mut strict = args;
    strict.push("--warnings-as-errors".into());
    assert_eq!(code(&run(&strict)), 1, "W_STATUS_SUSPENDED");
    let case = Case::status("S-002");
    assert_eq!(
        code(&run(status_with(
            &case,
            Some(RECEIPT_IDX),
            &["--warnings-as-errors"]
        ))),
        1
    );
    let case = Case::status("S-007");
    assert_eq!(
        code(&run(status_with(
            &case,
            Some(RECEIPT_IDX),
            &["--warnings-as-errors"]
        ))),
        2,
        "indeterminate stays 2"
    );
}

#[test]
fn status_agrees_with_the_receipt_command_on_the_state_of_the_same_entry() {
    for (id, _, _, _, _, state) in STATUS_VECTORS {
        if matches!(id, "S-007" | "S-008" | "S-010" | "S-021" | "S-022") {
            continue;
        }
        let case = Case::status(id);
        let from_receipt = json(&run(case.args()));
        let extra: &[&str] = if case.accept_suspended {
            &["--accept-suspended"]
        } else {
            &[]
        };
        let from_status = json(&run(status_with(&case, Some(RECEIPT_IDX), extra)));
        assert_eq!(from_receipt["status"], from_status["status"], "{id}");
        assert_eq!(from_receipt["status"]["state"].as_str(), state, "{id}");
        assert_eq!(from_receipt["result"], from_status["result"], "{id}");
    }
}

#[test]
fn the_help_of_status_lists_every_flag_and_says_what_an_index_is_for() {
    let output = run(["status", "--help"]);
    assert_eq!(code(&output), 0);
    assert!(output.stderr.is_empty());
    let help = stdout(&output);
    for flag in [
        "--idx",
        "--trust",
        "--trust-pin",
        "--now",
        "--skew",
        "--historical",
        "--status-max-age",
        "--accept-suspended",
        "--quiet",
        "--warnings-as-errors",
        "--format",
    ] {
        assert!(help.contains(flag), "{flag}: {help}");
    }
    for flag in [
        "--require-status",
        "--strict-revocation",
        "--status-list",
        "--online",
    ] {
        assert!(
            !help.contains(flag),
            "{flag} is not a flag of `status`: {help}"
        );
    }
    let line = |flag: &str| -> String {
        help.lines()
            .find(|line| line.trim_start().starts_with(flag))
            .unwrap_or_else(|| panic!("{flag}: {help}"))
            .to_owned()
    };
    let idx = line("--idx");
    assert!(idx.contains("without it"), "{idx}");
    assert!(idx.contains("only the token"), "{idx}");
    assert!(line("--accept-suspended").contains("--idx"), "{help}");
    assert!(line("--status-max-age").contains("ttl"), "{help}");
    assert!(line("--historical").contains("expired"), "{help}");
    assert!(help.contains("as of"), "the date the state is of: {help}");
    assert!(help.contains("Exit codes:"), "{help}");
    let table = |code: &str| -> String {
        help.lines()
            .skip_while(|line| !line.starts_with("Exit codes:"))
            .find(|line| line.trim_start().starts_with(code))
            .unwrap_or_else(|| panic!("exit {code}: {help}"))
            .to_owned()
    };
    let invalid = table("1 ");
    assert!(invalid.contains("E_STATUS_TOKEN"), "{invalid}");
    assert!(invalid.contains("not a status list token"), "{invalid}");
    let input = table("3 ");
    assert!(input.contains("cannot be read"), "{input}");
    assert!(input.contains("16 MiB"), "{input}");
    assert!(
        input.contains("trust bundle that is not well-formed JSON"),
        "{input}"
    );
    assert!(
        !input.contains(
            "a file that cannot be read, is larger than 16 MiB or is not well-formed JSON"
        ),
        "{input}"
    );
    assert!(!help.contains("conformance vector"), "{help}");
    for stale in [
        "not verified",
        "this version",
        "not available in this version",
    ] {
        assert!(!help.contains(stale), "`{stale}` in {help}");
    }
    let top = stdout(&run(["--help"]));
    assert!(
        top.lines()
            .any(|line| line.trim_start().starts_with("status") && line.contains("status list")),
        "{top}"
    );
}

#[test]
fn the_help_of_receipt_says_that_a_status_list_is_verified_and_what_the_new_flags_do() {
    let output = run(["receipt", "--help"]);
    assert_eq!(code(&output), 0);
    let help = stdout(&output);
    let line = |flag: &str| -> String {
        help.lines()
            .find(|line| line.trim_start().starts_with(flag))
            .unwrap_or_else(|| panic!("{flag}: {help}"))
            .to_owned()
    };
    let list = line("--status-list");
    for text in [
        "step 10",
        "JWS General",
        "compact",
        "as of the date of the list",
    ] {
        assert!(list.contains(text), "`{text}` in {list}");
    }
    for stale in ["not verified", "this version"] {
        assert!(!list.contains(stale), "`{stale}` in {list}");
    }
    let suspended = line("--accept-suspended");
    assert!(suspended.contains("SUSPENDED"), "{suspended}");
    assert!(suspended.contains("W_STATUS_SUSPENDED"), "{suspended}");
    let age = line("--status-max-age");
    assert!(age.contains("ttl"), "{age}");
    assert!(age.contains("W_STATUS_STALE"), "{age}");
    assert!(line("--require-status").contains("status list"), "{help}");
    assert!(line("--historical").contains("status list"), "{help}");
    let strict = line("--warnings-as-errors");
    assert!(strict.contains("W_STATUS_UNKNOWN"), "{strict}");
    assert!(strict.contains("W_INCLUSION_UNKNOWN"), "{strict}");
    assert!(
        strict.contains("without"),
        "a list removes W_STATUS_UNKNOWN: {strict}"
    );
}

fn lines_of(output: &Output) -> Vec<String> {
    stdout(output).lines().map(str::to_owned).collect()
}

#[test]
fn the_text_of_status_names_the_list_and_the_entry_it_read_and_says_when_none_was_read() {
    let alone = |case: &Case, idx: Option<u64>, extra: &[&str]| {
        let mut flags = vec!["--format", "text"];
        flags.extend(extra);
        run(status_with(case, idx, &flags))
    };
    let tail = |output: &Output| -> Vec<String> {
        let lines = lines_of(output);
        lines[lines.len() - 3..].to_vec()
    };

    let other = Case::status("S-008");
    let output = alone(&other, Some(RECEIPT_IDX), &[]);
    assert_eq!(code(&output), 0, "{}", stderr(&output));
    assert_eq!(
        tail(&output),
        [
            "list: https://status.glemo.io/receipts/2026-11/08".to_owned(),
            format!("state: entry {RECEIPT_IDX} is valid, as of {LIST_DATE}"),
            "result: valid".to_owned(),
        ],
        "the list of another receipt is named, so it cannot pass for the list of this one"
    );

    let revoked = Case::status("S-002");
    let output = alone(&revoked, None, &[]);
    assert_eq!(code(&output), 0, "{}", stderr(&output));
    assert_eq!(
        tail(&output),
        [
            "list: https://status.glemo.io/receipts/2026-11/07".to_owned(),
            "state: no entry was read, because no --idx was given: only the token was checked"
                .to_owned(),
            "result: valid".to_owned(),
        ],
        "a list that marks entries INVALID, checked without an index"
    );

    let expired = Case::status("S-007");
    let output = alone(&expired, None, &[]);
    assert_eq!(code(&output), 0);
    assert_eq!(
        tail(&output)[1],
        "state: no entry was read, because no --idx was given: only the token was checked"
    );
    let output = alone(&expired, Some(RECEIPT_IDX), &[]);
    assert_eq!(code(&output), 2, "{}", stderr(&output));
    assert_eq!(
        tail(&output),
        [
            "list: https://status.glemo.io/receipts/2026-11/07".to_owned(),
            format!("state: entry {RECEIPT_IDX} was not read"),
            "result: indeterminate".to_owned(),
        ]
    );

    for (id, idx, name) in [
        ("S-003", RECEIPT_IDX, "suspended"),
        ("S-005", RECEIPT_IDX, "consumed"),
        ("S-001", 1, "suspended"),
    ] {
        let case = Case::status(id);
        let output = alone(&case, Some(idx), &[]);
        assert_eq!(
            lines_of(&output)[lines_of(&output).len() - 2],
            format!("state: entry {idx} is {name}, as of {LIST_DATE}"),
            "{id}"
        );
    }
    let case = Case::status("S-009");
    let output = alone(&case, Some(RECEIPT_IDX), &[]);
    assert!(
        lines_of(&output).contains(&"list: https://status.glemo.io/receipts/2026-11/07".to_owned())
    );

    let case = Case::status("S-001");
    let flipped = tampered(&case, "text-flipped", |token| {
        let signature = token["signatures"][0]["signature"]
            .as_str()
            .expect("a signature")
            .to_owned();
        let first = if signature.starts_with('A') { 'B' } else { 'A' };
        token["signatures"][0]["signature"] = format!("{first}{}", &signature[1..]).into();
    });
    let mut args = with_list(&case, &flipped);
    args.extend(["--format", "text"].map(OsString::from));
    let output = run(&args);
    assert_eq!(code(&output), 1);
    let lines = lines_of(&output);
    assert!(
        lines
            .iter()
            .all(|line| !line.starts_with("list:") && !line.starts_with("state:")),
        "a token that is not authentic names no list and no state: {lines:?}"
    );
    assert_eq!(lines.last().map(String::as_str), Some("result: invalid"));
    assert!(
        lines.iter().any(|line| line
            .starts_with("fail status_token E_STATUS_TOKEN: signature 0 (ES256) does not verify")),
        "{lines:?}"
    );

    for id in ["S-001", "S-002", "S-006", "S-007", "S-008", "S-009"] {
        let case = Case::status(id);
        for idx in [None, Some(RECEIPT_IDX)] {
            let text = stdout(&alone(&case, idx, &[]));
            for claim in [
                "currently",
                "at present",
                "still valid",
                "not revoked",
                "valid now",
            ] {
                assert!(!text.contains(claim), "{id}: `{claim}` in {text}");
            }
            assert!(
                text.lines()
                    .filter(|line| line.starts_with("list:") || line.starts_with("state:"))
                    .all(|line| !line.contains("now")),
                "{id}: {text}"
            );
        }
    }
}

#[test]
fn the_receipt_flags_that_act_on_a_status_list_need_one() {
    let case = Case::vector("R-001");
    for (flag, args) in [
        ("--accept-suspended", vec!["--accept-suspended"]),
        ("--status-max-age", vec!["--status-max-age", "60"]),
        ("both", vec!["--accept-suspended", "--status-max-age", "60"]),
    ] {
        let output = run(with(&case, &args));
        assert_eq!(code(&output), 64, "{flag}: {}", stderr(&output));
        assert!(output.stdout.is_empty(), "{flag}");
        assert!(
            stderr(&output).contains("--status-list"),
            "{flag}: {}",
            stderr(&output)
        );
    }
    let listed = Case::status("S-003");
    for args in [vec!["--accept-suspended"], vec!["--status-max-age", "60"]] {
        assert_ne!(code(&run(with(&listed, &args))), 64, "{args:?}");
    }
    let help = stdout(&run(["receipt", "--help"]));
    for flag in ["--accept-suspended", "--status-max-age"] {
        let line = help
            .lines()
            .find(|line| line.trim_start().starts_with(flag))
            .expect("the flag");
        assert!(line.contains("needs --status-list"), "{line}");
    }
}
