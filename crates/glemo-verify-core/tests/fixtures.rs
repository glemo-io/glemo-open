//! The fixtures of `vectors/fixtures`: receipts that are not vectors of the profile's list, each with the frozen report
//! of the verifier.

extern crate alloc;

mod common;

use common::b64_decode;
use glemo_formats::Code;
use glemo_verify_core::trust::TrustBundle;
use glemo_verify_core::{CheckStatus, Inputs, Report, Result3, VerifyOptions, verify_receipt};
use serde_json::Value;
use std::fs;
use std::path::PathBuf;

fn run(name: &str) -> (Report, Vec<u8>) {
    let dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../vectors/fixtures")
        .join(name);
    let read = |path: &str| fs::read(dir.join(path)).unwrap_or_else(|_| panic!("{name}/{path}"));
    let pin: [u8; 32] = b64_decode(String::from_utf8(read("input/pin")).expect("text").trim())
        .try_into()
        .expect("a pin");
    let bundle = TrustBundle::from_anchor(&read("input/trust.json"), &pin).expect("the bundle");
    let options: Value = serde_json::from_slice(&read("input/options.json")).expect("options");
    let mut opts = VerifyOptions::new(options["now"].as_u64().expect("now"));
    opts.i_am_audience = options["i_am_audience"].as_bool().unwrap_or(false);
    let report = verify_receipt(&read("input/receipt.json"), &Inputs::new(&bundle), &opts);
    (report, read("expected/report.json"))
}

#[test]
fn every_fixture_reports_what_is_frozen() {
    let root = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../vectors/fixtures");
    let mut names: Vec<String> = fs::read_dir(root)
        .expect("fixtures")
        .map(|entry| {
            entry
                .expect("entry")
                .file_name()
                .to_string_lossy()
                .into_owned()
        })
        .collect();
    names.sort();
    assert_eq!(names.len(), 7);
    for name in names {
        let (report, frozen) = run(&name);
        assert_eq!(report.to_json().as_bytes(), frozen.as_slice(), "{name}");
    }
}

#[test]
fn the_disclosure_fixtures_show_their_rules() {
    for (name, result, code) in [
        (
            "disclosure-digest-not-in-payload",
            Result3::Invalid,
            Code::DisclosureDigest,
        ),
        (
            "disclosure-repeated",
            Result3::Invalid,
            Code::DisclosureDigest,
        ),
        (
            "disclosure-name-collision",
            Result3::Invalid,
            Code::DisclosureCollision,
        ),
        ("disclosure-short-salt", Result3::Valid, Code::SaltShort),
    ] {
        let (report, _) = run(name);
        assert_eq!(report.result, result, "{name}");
        let check = report
            .checks
            .iter()
            .find(|check| check.id == "disclosures")
            .expect("a disclosures check");
        assert_eq!(check.code, Some(code), "{name}");
        assert_eq!(
            check.status,
            if result == Result3::Valid {
                CheckStatus::Warn
            } else {
                CheckStatus::Fail
            },
            "{name}"
        );
    }
}

#[test]
fn a_receipt_bound_to_a_holder_key_needs_a_key_binding_unless_the_verifier_is_the_audience() {
    for (name, result, exit, kb_status) in [
        (
            "holder-bound-receipt-without-key-binding",
            Result3::Invalid,
            1,
            CheckStatus::Fail,
        ),
        (
            "holder-bound-receipt-as-audience",
            Result3::Valid,
            0,
            CheckStatus::Skipped,
        ),
    ] {
        let dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("../../vectors/fixtures")
            .join(name);
        assert!(dir.is_dir(), "{name} is a fixture");
        let (report, frozen) = run(name);
        assert_eq!(report.to_json().as_bytes(), frozen.as_slice(), "{name}");
        assert_eq!(report.result, result, "{name}");
        assert_eq!(report.exit_code(), exit, "{name}");
        let expected = fs::read_to_string(dir.join("expected/exit_code")).expect("an exit code");
        assert_eq!(expected.trim(), exit.to_string(), "{name}");
        let check = report
            .checks
            .iter()
            .find(|check| check.id == "key_binding")
            .expect("a key binding check");
        assert_eq!(check.status, kb_status, "{name}");
        assert_eq!(
            check.code,
            (kb_status == CheckStatus::Fail).then_some(Code::KbRequired),
            "{name}"
        );
        assert!(
            report
                .warnings()
                .iter()
                .all(|code| *code != Code::KbRequired)
        );
    }
}
