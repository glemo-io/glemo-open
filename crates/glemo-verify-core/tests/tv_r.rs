//! Receipt verification, steps 1 to 7 and 15 of profile section 3.2, over the vectors R-001 to R-047 of section 6.6 and
//! the authorization receipt fixture.
//!
//! The vectors live in `vectors/TV-R` and are read from disk, with the signatures made for real by the emitter in
//! `tools/glemo-vectors`. `vectors/MANIFEST.json` was written by hand from the profile and is the authority: every
//! frozen `expected/report.json` must agree with it, and the verifier must reproduce each report byte for byte.

extern crate alloc;

mod common;

use alloc::collections::BTreeSet;
use common::bundle::{Signer, canonical};
use common::{b64, b64_decode};
use glemo_formats::Code;
use glemo_formats::claims::Date;
use glemo_verify_core::trust::TrustBundle;
use glemo_verify_core::{
    CheckStatus, Disclosure, Inputs, Report, Result3, SmtProof, VerifyOptions, verify_receipt,
};
use serde_json::Value;
use std::fs;
use std::path::PathBuf;

const ISSUER: &str = "https://issuer.glemo.io";
const IAT: u64 = 1_793_534_400;
const EXP: u64 = IAT + 30 * 86_400;
const BUNDLE_IAT: u64 = IAT - 100_000;
const BUNDLE_EXP: u64 = BUNDLE_IAT + 90 * 86_400;
const UNKNOWN: [&str; 2] = ["W_STATUS_UNKNOWN", "W_INCLUSION_UNKNOWN"];

fn vectors() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../vectors")
}

struct Case {
    receipt: Vec<u8>,
    bundle: TrustBundle,
    options: VerifyOptions,
    prev: Option<Vec<u8>>,
}

fn load(dir: &str) -> Case {
    let input = vectors().join(dir).join("input");
    let read = |name: &str| fs::read(input.join(name)).unwrap_or_else(|_| panic!("{dir}/{name}"));
    let pin: [u8; 32] = b64_decode(String::from_utf8(read("pin")).expect("text").trim())
        .try_into()
        .expect("a 32-byte pin");
    let bundle = TrustBundle::from_anchor(&read("trust.json"), &pin).expect("the pinned bundle");
    let options: Value = serde_json::from_slice(&read("options.json")).expect("options.json");
    let mut opts = VerifyOptions::new(options["now"].as_u64().expect("now"));
    opts.max_skew = u32::try_from(options["max_skew"].as_u64().expect("max_skew")).expect("u32");
    opts.historical = options["historical"].as_bool().expect("historical");
    opts.strict_revocation = options["strict_revocation"]
        .as_bool()
        .expect("strict_revocation");
    Case {
        receipt: read("receipt.json"),
        bundle,
        options: opts,
        prev: fs::read(input.join("prev.json")).ok(),
    }
}

fn case(id: &str) -> Case {
    load(&format!("TV-R/{id}"))
}

fn run(case: &Case) -> Report {
    let mut inputs = Inputs::new(&case.bundle);
    inputs.prev_receipt = case.prev.as_deref();
    verify_receipt(&case.receipt, &inputs, &case.options)
}

fn report(id: &str) -> Report {
    run(&case(id))
}

fn failing(report: &Report) -> Vec<(&str, Code)> {
    report
        .checks
        .iter()
        .filter(|check| check.status == CheckStatus::Fail)
        .map(|check| (check.id.as_str(), check.code.expect("a failure has a code")))
        .collect()
}

fn warned(report: &Report) -> Vec<(&str, Code)> {
    report
        .checks
        .iter()
        .filter(|check| check.status == CheckStatus::Warn)
        .map(|check| (check.id.as_str(), check.code.expect("a warning has a code")))
        .collect()
}

fn rejected(id: &str, step: &str, code: Code) {
    let report = report(id);
    assert_eq!(report.result, Result3::Invalid, "{id}");
    assert_eq!(report.code(), Some(code), "{id}");
    assert_eq!(failing(&report).first(), Some(&(step, code)), "{id}");
    assert_eq!(report.exit_code(), 1, "{id}");
    assert!(
        report.asserted_by.is_none(),
        "{id}: an invalid receipt asserts nothing"
    );
}

fn accepted(id: &str) -> Report {
    let report = report(id);
    assert_eq!(report.result, Result3::Valid, "{id}: {:?}", report.checks);
    assert_eq!(report.code(), None, "{id}");
    assert_eq!(report.exit_code(), 0, "{id}");
    assert!(failing(&report).is_empty(), "{id}");
    report
}

fn step<'r>(report: &'r Report, id: &str) -> &'r glemo_verify_core::Check {
    report
        .checks
        .iter()
        .find(|check| check.id == id)
        .unwrap_or_else(|| panic!("the report has a {id} check: {:?}", report.checks))
}

fn vector_dirs() -> Vec<String> {
    let mut dirs: Vec<String> = fs::read_dir(vectors().join("TV-R"))
        .expect("TV-R")
        .filter_map(|entry| {
            let entry = entry.expect("an entry");
            entry
                .path()
                .is_dir()
                .then(|| entry.file_name().to_string_lossy().into_owned())
        })
        .collect();
    dirs.sort();
    dirs
}

#[test]
fn tv_r_all_vectors() {
    let dirs = vector_dirs();
    assert_eq!(dirs.len(), 45, "R-001 to R-047 except R-030 and R-035");
    for id in dirs {
        let expected = fs::read(vectors().join(format!("TV-R/{id}/expected/report.json")))
            .unwrap_or_else(|_| panic!("{id}: expected/report.json is frozen"));
        let report = report(&id);
        assert_eq!(
            report.to_json().as_bytes(),
            expected.as_slice(),
            "{id}: the report is the frozen one"
        );
    }
}

fn manifest() -> Value {
    serde_json::from_slice(&fs::read(vectors().join("MANIFEST.json")).expect("a manifest"))
        .expect("JSON")
}

#[test]
fn every_frozen_report_agrees_with_the_manifest() {
    let manifest = manifest();
    let mut checked = 0;
    for entry in manifest["vectors"].as_array().expect("an array") {
        if entry["suite"] != "TV-R" || entry.get("deferred").is_some() {
            continue;
        }
        let id = entry["id"].as_str().expect("an id");
        let dir = vectors().join(format!("TV-R/{id}"));
        let frozen: Value =
            serde_json::from_slice(&fs::read(dir.join("expected/report.json")).expect("a report"))
                .expect("the report is JSON");
        let live = report(id);

        let result = entry["result"].as_str().expect("a result");
        assert_eq!(frozen["result"], result, "{id}: result");
        let mut codes: Vec<&str> = Vec::new();
        let mut warnings: BTreeSet<&str> = BTreeSet::new();
        for check in frozen["checks"].as_array().expect("checks") {
            let Some(code) = check["code"].as_str() else {
                continue;
            };
            if check["status"] == "fail" {
                codes.push(code);
            } else if code.starts_with("W_") {
                warnings.insert(code);
            }
        }
        match entry["code"].as_str() {
            Some(code) => assert_eq!(codes.first().copied(), Some(code), "{id}: first fatal code"),
            None => assert!(codes.is_empty(), "{id}: no fatal check: {codes:?}"),
        }
        let listed: BTreeSet<&str> = entry["warnings"]
            .as_array()
            .expect("warnings")
            .iter()
            .map(|code| code.as_str().expect("a code"))
            .collect();
        let others: BTreeSet<&str> = warnings
            .iter()
            .copied()
            .filter(|code| !UNKNOWN.contains(code))
            .collect();
        assert_eq!(others, listed, "{id}: warnings other than the two unknowns");
        for unknown in UNKNOWN {
            assert_eq!(
                warnings.contains(unknown),
                result == "valid",
                "{id}: {unknown} is reported exactly when steps 10 and 11 are reached"
            );
        }

        let exit = fs::read_to_string(dir.join("expected/exit_code")).expect("an exit code");
        assert_eq!(exit.trim(), entry["exit_code"].to_string(), "{id}");
        assert_eq!(
            u64::from(live.exit_code()),
            entry["exit_code"],
            "{id}: exit code"
        );

        if result == "valid" {
            assert_eq!(
                frozen["asserted_by"]["decision"], entry["asserted_by"]["decision"],
                "{id}: asserted_by"
            );
            assert_eq!(frozen["asserted_by"]["evidence"], ISSUER, "{id}");
            assert_eq!(frozen["asserted_by"]["policy"], ISSUER, "{id}");
        } else {
            assert!(frozen["asserted_by"].is_null(), "{id}");
        }
        assert_eq!(frozen["profile"], "glemo-receipt/1.0", "{id}");
        checked += 1;
    }
    assert_eq!(checked, 45);
}

#[test]
fn r_005_and_r_006_an_invalid_signature_of_either_algorithm_is_fatal() {
    rejected("R-005", "signature.0", Code::SigInvalid);
    assert_eq!(
        step(&report("R-005"), "signature.1").status,
        CheckStatus::Pass
    );
    rejected("R-006", "signature.1", Code::SigInvalid);
    assert_eq!(
        step(&report("R-006"), "signature.0").status,
        CheckStatus::Pass
    );
}

#[test]
fn r_007_a_removed_signature_breaks_the_signature_policy_before_anything_is_verified() {
    rejected("R-007", "sig_policy", Code::SigPolicyUnmet);
    let report = report("R-007");
    assert!(
        report
            .checks
            .iter()
            .all(|check| !check.id.starts_with("signature.")),
        "no signature was verified"
    );
}

#[test]
fn r_009_another_key_of_the_same_algorithm_is_not_the_signer_of_the_policy() {
    rejected("R-009", "sig_policy", Code::SigPolicyUnmet);
}

#[test]
fn r_025_a_high_s_is_its_own_code() {
    rejected("R-025", "signature.0", Code::SigHighS);
}

#[test]
fn r_033_a_required_cosigner_that_is_absent_fails_the_policy() {
    rejected("R-033", "sig_policy", Code::SigPolicyUnmet);
}

#[test]
fn r_034_an_optional_cosigner_with_an_invalid_signature_is_a_warning() {
    let report = accepted("R-034");
    assert_eq!(warned(&report), [("signature.2", Code::CosignerInvalid)]);
    assert_eq!(step(&report, "signature.0").status, CheckStatus::Pass);
    assert_eq!(step(&report, "signature.1").status, CheckStatus::Pass);
}

#[test]
fn r_047_a_signature_that_no_cosigner_declares_is_unexpected() {
    rejected("R-047", "sig_policy", Code::SigUnexpected);
}

fn flip_signature(receipt: &[u8], index: usize) -> Vec<u8> {
    let mut object: Value = serde_json::from_slice(receipt).expect("a receipt");
    let signature = object["signatures"][index]["signature"]
        .as_str()
        .expect("a signature")
        .to_owned();
    let mut bytes = b64_decode(&signature);
    bytes[0] ^= 0x01;
    object["signatures"][index]["signature"] = b64(&bytes).into();
    serde_json::to_vec(&object).expect("JSON")
}

#[test]
fn an_unexpected_signature_is_rejected_before_any_signature_is_verified() {
    let mut vector = case("R-047");
    vector.receipt = flip_signature(&vector.receipt, 0);
    let report = run(&vector);
    assert_eq!(report.code(), Some(Code::SigUnexpected));
    assert!(
        report
            .checks
            .iter()
            .all(|check| !check.id.starts_with("signature."))
    );
}

#[test]
fn all_present_signatures_are_verified() {
    let mut vector = case("R-001");
    vector.receipt = flip_signature(&flip_signature(&vector.receipt, 0), 1);
    let report = run(&vector);
    assert_eq!(report.result, Result3::Invalid);
    assert_eq!(
        failing(&report),
        [
            ("signature.0", Code::SigInvalid),
            ("signature.1", Code::SigInvalid)
        ],
        "both signatures are verified and both failures are reported"
    );

    let report = self::report("R-034");
    for index in 0..3 {
        assert_eq!(
            step(&report, &format!("signature.{index}")).status,
            if index == 2 {
                CheckStatus::Warn
            } else {
                CheckStatus::Pass
            },
            "signature {index}"
        );
    }
    assert!(report.checks.iter().all(|check| check.id != "signature.3"));
}

#[test]
fn r_016_to_r_019_time_and_historical_mode() {
    rejected("R-016", "time", Code::TimeIatFuture);
    let report = accepted("R-017");
    assert!(warned(&report).is_empty());
    rejected("R-018", "time", Code::TimeExp);
    let report = accepted("R-019");
    assert_eq!(warned(&report), [("time", Code::Expired)]);
}

#[test]
fn the_skew_decides_the_edges_of_the_clock() {
    let mut vector = case("R-001");
    vector.options.now = IAT - 300;
    assert_eq!(run(&vector).result, Result3::Valid);
    vector.options.now = IAT - 301;
    assert_eq!(run(&vector).code(), Some(Code::TimeIatFuture));
    vector.options.now = EXP + 300;
    assert_eq!(run(&vector).result, Result3::Valid);
    vector.options.now = EXP + 301;
    assert_eq!(run(&vector).code(), Some(Code::TimeExp));
    vector.options.max_skew = 0;
    vector.options.now = EXP;
    assert_eq!(run(&vector).result, Result3::Valid);
    vector.options.now = EXP + 1;
    assert_eq!(run(&vector).code(), Some(Code::TimeExp));
    vector.options.now = u64::MAX;
    vector.options.max_skew = u32::MAX;
    assert_eq!(failing(&run(&vector)), [("trust_bundle", Code::TimeExp)]);
    vector.options.historical = true;
    let report = run(&vector);
    assert_eq!(report.result, Result3::Valid, "{:?}", report.checks);
}

/// `receipt` with `nbf` added to its claims and every signature made again with its test key from `vectors/keys`.
fn with_nbf(receipt: &[u8], nbf: u64) -> Vec<u8> {
    let seeds: Value =
        serde_json::from_slice(&fs::read(vectors().join("keys/seeds.json")).expect("seeds.json"))
            .expect("seeds.json");
    let mut receipt: Value = serde_json::from_slice(receipt).expect("a receipt");
    let mut claims: Value =
        serde_json::from_slice(&b64_decode(receipt["payload"].as_str().expect("payload")))
            .expect("the claims");
    claims["nbf"] = Value::from(nbf);
    let payload = b64(&canonical(&claims));
    for signature in receipt["signatures"].as_array_mut().expect("signatures") {
        let protected = signature["protected"]
            .as_str()
            .expect("protected")
            .to_owned();
        let header: Value =
            serde_json::from_slice(&b64_decode(&protected)).expect("a protected header");
        let key = seeds["keys"]
            .as_array()
            .expect("keys")
            .iter()
            .find(|key| key["kid"] == header["kid"])
            .expect("a test key");
        let label = key["label"].as_str().expect("label");
        let signer = match key["alg"].as_str() {
            Some("ES256") => Signer::es256(label),
            Some("ML-DSA-65") => Signer::ml_dsa(label),
            other => panic!("no test signer for {other:?}"),
        };
        let input = format!("{protected}.{payload}");
        signature["signature"] = Value::from(b64(&signer.sign(input.as_bytes())));
    }
    receipt["payload"] = Value::from(payload);
    serde_json::to_vec(&receipt).expect("serializable")
}

#[test]
fn an_nbf_exactly_the_skew_ahead_of_the_clock_is_not_in_the_future() {
    for historical in [false, true] {
        let mut vector = case("R-001");
        vector.options.historical = historical;
        let skew = u64::from(vector.options.max_skew);
        vector.receipt = with_nbf(&vector.receipt, IAT + skew);
        vector.options.now = IAT;
        let report = run(&vector);
        assert_eq!(
            report.result,
            Result3::Valid,
            "historical {historical}: {:?}",
            report.checks
        );
        assert_eq!(step(&report, "time").status, CheckStatus::Pass);
        vector.options.now = IAT - 1;
        assert_eq!(
            failing(&run(&vector)),
            [("time", Code::TimeNbf)],
            "historical {historical}"
        );
    }
}

#[test]
fn r_026_to_r_029_the_validity_and_revocation_of_the_issuer_key() {
    rejected("R-026", "keys", Code::KeyNotValidAtIat);
    rejected("R-027", "keys", Code::KeyRevoked);
    let report = accepted("R-028");
    assert_eq!(warned(&report), [("keys", Code::KeyRevokedAfterIat)]);
    rejected("R-029", "keys", Code::KeyRevoked);
    let mut loose = case("R-029");
    loose.options.strict_revocation = false;
    assert_eq!(run(&loose).result, Result3::Valid);
}

#[test]
fn a_revocation_within_the_skew_of_iat_is_fatal() {
    let mut vector = case("R-028");
    vector.options.max_skew = 86_400;
    assert_eq!(failing(&run(&vector)), [("keys", Code::KeyRevoked)]);
    vector.options.max_skew = 86_399;
    let report = run(&vector);
    assert_eq!(report.result, Result3::Valid);
    assert_eq!(warned(&report), [("keys", Code::KeyRevokedAfterIat)]);
}

#[test]
fn r_039_to_r_046_the_signer_of_the_decision() {
    rejected("R-039", "decision_signer", Code::DecisionSignerPolicy);
    rejected("R-040", "decision_signer", Code::DecisionSignerMismatch);
    rejected("R-041", "decision_signer", Code::DecisionSignerMissing);
    rejected("R-042", "decision_signer", Code::DecisionKeyUnknown);
    rejected("R-043", "decision_signer", Code::IssuerScope);
    rejected("R-046", "decision_signer", Code::DecisionSigInvalid);
    let report = report("R-046");
    assert!(
        report
            .checks
            .iter()
            .all(|check| !check.id.starts_with("signature.")),
        "step 4b comes before step 6"
    );
}

#[test]
fn r_044_and_r_045_the_asserter_of_the_decision() {
    let report = accepted("R-044");
    assert_eq!(
        warned(&report),
        [("decision_signer", Code::ModeIssuerVerdict)]
    );
    let asserted = report.asserted_by.as_ref().expect("asserted_by");
    assert_eq!(asserted.decision, ISSUER);
    assert_eq!(
        (asserted.evidence.as_str(), asserted.policy.as_str()),
        (ISSUER, ISSUER)
    );

    let report = accepted("R-045");
    let asserted = report.asserted_by.as_ref().expect("asserted_by");
    assert_eq!(
        asserted.decision,
        "9SUfSHl9mXPPtoRqgjoZlxOHsoZYoJBQeXX_ivkKxxM"
    );
    assert_ne!(asserted.decision, ISSUER);
    assert_eq!(
        (asserted.evidence.as_str(), asserted.policy.as_str()),
        (ISSUER, ISSUER)
    );
}

#[test]
fn r_036_a_prev_that_does_not_match_is_a_warning() {
    let report = accepted("R-036");
    assert_eq!(warned(&report), [("prev", Code::PrevMismatch)]);
    let mut vector = case("R-036");
    vector.prev = None;
    let report = run(&vector);
    assert_eq!(step(&report, "prev").status, CheckStatus::Skipped);
    assert!(warned(&report).is_empty());
}

#[test]
fn the_early_failures_of_steps_1_to_3_keep_their_codes() {
    rejected("R-032", "envelope", Code::Size);
    rejected("R-008", "headers", Code::AlgNotAllowed);
    rejected("R-010", "headers", Code::Typ);
    rejected("R-011", "headers", Code::HeaderForbidden);
    rejected("R-012", "headers", Code::CritUnsupported);
    rejected("R-004", "payload", Code::ReasonRequired);
    rejected("R-013", "payload", Code::CritUnsupported);
    rejected("R-014", "payload", Code::ProfileUnsupported);
    rejected("R-020", "payload", Code::Schema);
    rejected("R-022", "payload", Code::TrustLevelInconsistent);
    rejected("R-023", "payload", Code::AttestorSet);
    rejected("R-031", "payload", Code::HashAlg);
    rejected("R-038", "payload", Code::Schema);
}

#[test]
fn valid_receipts_that_other_vectors_alter() {
    for id in ["R-001", "R-002", "R-003", "R-015", "R-037"] {
        let report = accepted(id);
        assert!(warned(&report).is_empty(), "{id}");
        let asserted = report.asserted_by.expect("asserted_by");
        assert_eq!(
            asserted.decision,
            "9SUfSHl9mXPPtoRqgjoZlxOHsoZYoJBQeXX_ivkKxxM"
        );
    }
}

#[test]
fn steps_8_to_14_report_skipped_without_inputs() {
    let report = accepted("R-001");
    let disclosures = step(&report, "disclosures");
    assert_eq!(disclosures.status, CheckStatus::Pass);
    for id in [
        "key_binding",
        "attestations",
        "policy_document",
        "nullifiers",
    ] {
        let check = step(&report, id);
        assert_eq!(check.status, CheckStatus::Skipped, "{id}");
        assert_eq!(check.code, None, "{id}");
    }
    let status = step(&report, "status");
    assert_eq!(
        (status.status, status.code),
        (CheckStatus::Skipped, Some(Code::StatusUnknown))
    );
    let inclusion = step(&report, "inclusion");
    assert_eq!(
        (inclusion.status, inclusion.code),
        (CheckStatus::Skipped, Some(Code::InclusionUnknown))
    );
    assert_eq!(
        report.warnings(),
        [Code::StatusUnknown, Code::InclusionUnknown]
    );
    let info = report.status.as_ref().expect("status info");
    assert_eq!(info.as_of, None);
    assert_eq!(info.idx, 184_234);
    assert_eq!(info.uri, "https://status.glemo.io/receipts/2026-11/07");
    assert_eq!(info.state.as_str(), "unknown");
    let transparency = report.transparency.as_ref().expect("transparency info");
    assert_eq!((transparency.as_of, transparency.anchored), (None, None));
    assert!(!transparency.witnessed);
    assert!(report.claims.is_some());
    assert_eq!(report.profile, "glemo-receipt/1.0");
}

fn header_disclosures(receipt: &[u8]) -> Vec<String> {
    let object: Value = serde_json::from_slice(receipt).expect("a receipt");
    object["signatures"][0]["header"]["disclosures"]
        .as_array()
        .expect("disclosures")
        .iter()
        .map(|text| text.as_str().expect("a string").to_owned())
        .collect()
}

fn with_header_disclosures(receipt: &[u8], disclosures: &[String]) -> Vec<u8> {
    let mut object: Value = serde_json::from_slice(receipt).expect("a receipt");
    object["signatures"][0]["header"]["disclosures"] = disclosures.into();
    serde_json::to_vec(&object).expect("JSON")
}

fn disclosure_text(array: &Value) -> String {
    b64(serde_json::to_string(array).expect("JSON").as_bytes())
}

#[test]
fn the_disclosures_a_receipt_carries_are_verified_and_applied() {
    let report = accepted("R-001");
    let check = step(&report, "disclosures");
    assert_eq!(check.status, CheckStatus::Pass);
    let json: Value = serde_json::from_str(&report.to_json()).expect("JSON");
    let claims = &json["claims"];
    assert!(claims.get("_sd").is_none() && claims.get("_sd_alg").is_none());
    assert!(
        claims["sub"]
            .as_str()
            .is_some_and(|sub| sub.starts_with("urn:glemo:sub:")),
        "sub is disclosed: {}",
        claims["sub"]
    );
    assert_eq!(claims["evidence"][0]["selectors"][0]["value"], 3_600_000);
    assert!(claims["evidence"][0]["selectors"][0].get("_sd").is_none());
    assert_eq!(claims["evidence"][1]["selectors"][0]["value"], 96_000);
}

#[test]
fn a_corrupted_carried_disclosure_is_a_digest_error_whatever_the_corruption() {
    let vector = case("R-001");
    let carried = header_disclosures(&vector.receipt);
    assert_eq!(carried.len(), 4);
    for index in 0..carried.len() {
        for position in (0..carried[index].len()).step_by(5) {
            let mut text = carried[index].clone().into_bytes();
            text[position] = if text[position] == b'A' { b'B' } else { b'A' };
            let mut changed = carried.clone();
            changed[index] = String::from_utf8(text).expect("ASCII");
            let mut copy = case("R-001");
            copy.receipt = with_header_disclosures(&vector.receipt, &changed);
            let report = run(&copy);
            assert_eq!(report.result, Result3::Invalid, "{index} {position}");
            assert_eq!(
                failing(&report).first(),
                Some(&("disclosures", Code::DisclosureDigest)),
                "{index} {position}"
            );
        }
    }
}

#[test]
fn a_repeated_a_missing_and_an_extra_disclosure_are_digest_errors() {
    let vector = case("R-001");
    let carried = header_disclosures(&vector.receipt);
    let mut repeated = carried.clone();
    repeated.push(carried[0].clone());
    let extra = disclosure_text(&serde_json::json!(["c2FsdHNhbHRzYWx0c2FsdA", "extra", 1]));
    let mut with_extra = carried.clone();
    with_extra.push(extra);
    let array_element = disclosure_text(&serde_json::json!(["c2FsdHNhbHRzYWx0c2FsdA", 1]));
    let mut with_element = carried.clone();
    with_element.push(array_element);
    for changed in [
        repeated,
        with_extra,
        with_element,
        Vec::from(["!!".to_owned()]),
    ] {
        let mut copy = case("R-001");
        copy.receipt = with_header_disclosures(&vector.receipt, &changed);
        let report = run(&copy);
        assert_eq!(report.result, Result3::Invalid, "{changed:?}");
        assert_eq!(
            failing(&report).first(),
            Some(&("disclosures", Code::DisclosureDigest))
        );
    }
    let mut none = case("R-001");
    none.receipt = with_header_disclosures(&vector.receipt, &[]);
    let report = run(&none);
    assert_eq!(
        report.result,
        Result3::Valid,
        "digests with no disclosure are decoys"
    );
    let json: Value = serde_json::from_str(&report.to_json()).expect("JSON");
    assert!(json["claims"].get("sub").is_none());
}

#[test]
fn disclosures_the_caller_supplies_take_the_same_path_as_the_carried_ones() {
    let vector = case("R-001");
    let carried: Vec<Disclosure> = header_disclosures(&vector.receipt)
        .into_iter()
        .map(Disclosure::new)
        .collect();
    let mut inputs = Inputs::new(&vector.bundle);
    inputs.disclosures = Some(&carried);
    let report = verify_receipt(&vector.receipt, &inputs, &vector.options);
    assert_eq!(report.result, Result3::Valid, "{:?}", report.checks);

    let mut bare = case("R-001");
    bare.receipt = with_header_disclosures(&vector.receipt, &[]);
    let report = verify_receipt(&bare.receipt, &inputs, &bare.options);
    assert_eq!(report.result, Result3::Valid, "{:?}", report.checks);
    assert_eq!(
        serde_json::from_str::<Value>(&report.to_json()).expect("JSON")["claims"]["evidence"][0]["selectors"]
            [0]["value"],
        3_600_000
    );

    let stray = [Disclosure::new(disclosure_text(&serde_json::json!([
        "c2FsdHNhbHRzYWx0c2FsdA",
        "stray",
        1
    ])))];
    inputs.disclosures = Some(&stray);
    let report = verify_receipt(&vector.receipt, &inputs, &vector.options);
    assert_eq!(report.code(), Some(Code::DisclosureDigest));
}

#[test]
fn inclusion_receipts_attached_to_the_receipt_are_an_input_this_version_does_not_verify() {
    let vector = case("R-001");
    let mut object: Value = serde_json::from_slice(&vector.receipt).expect("a receipt");
    object["signatures"][0]["header"]["receipts"] = serde_json::json!(["AAAA"]);
    let mut attached = case("R-001");
    attached.receipt = serde_json::to_vec(&object).expect("JSON");
    let report = run(&attached);
    assert_eq!(report.result, Result3::Indeterminate);
    assert_eq!(step(&report, "inclusion").status, CheckStatus::Unsupported);
    assert_eq!(report.exit_code(), 2);
}

#[test]
fn a_required_state_or_inclusion_that_cannot_be_checked_is_indeterminate() {
    for (flag, exit) in [("status", 2), ("inclusion", 2), ("witnessed", 2)] {
        let mut vector = case("R-001");
        match flag {
            "status" => vector.options.require_status = true,
            "inclusion" => vector.options.require_inclusion = true,
            _ => vector.options.require_witnessed = true,
        }
        let report = run(&vector);
        assert_eq!(report.result, Result3::Indeterminate, "{flag}");
        assert_eq!(report.exit_code(), exit, "{flag}");
        assert!(failing(&report).is_empty(), "{flag}");
    }
    let mut vector = case("R-005");
    vector.options.require_status = true;
    assert_eq!(
        run(&vector).result,
        Result3::Invalid,
        "a failure outranks a gap"
    );
}

#[test]
fn an_input_of_a_step_this_version_does_not_perform_is_never_ignored_into_valid() {
    let bundle_case = case("R-001");
    let proofs = [SmtProof::new(vec![0xA0])];
    let attestation: &[u8] = &[0xD2, 0x84];
    let attestations = [attestation];
    for (id, fill) in [
        ("key_binding", 1),
        ("status", 2),
        ("inclusion", 3),
        ("inclusion", 4),
        ("attestations", 5),
        ("policy_document", 6),
        ("nullifiers", 7),
    ] {
        let mut inputs = Inputs::new(&bundle_case.bundle);
        match fill {
            1 => inputs.kb_jwt = Some("eyJhbGciOiJFUzI1NiJ9.e30.AA"),
            2 => inputs.status_list_token = Some(b"token"),
            3 => inputs.checkpoint = Some(b"checkpoint"),
            4 => inputs.inclusion_receipt = Some(b"inclusion"),
            5 => inputs.attestations = &attestations,
            6 => inputs.policy_document = Some(b"{}"),
            _ => inputs.nullifier_proofs = &proofs,
        }
        let report = verify_receipt(&bundle_case.receipt, &inputs, &bundle_case.options);
        assert_eq!(report.result, Result3::Indeterminate, "{id} {fill}");
        assert_eq!(report.exit_code(), 2, "{id} {fill}");
        let check = step(&report, id);
        assert_eq!(check.status, CheckStatus::Unsupported, "{id} {fill}");
        assert!(
            check.detail.contains("not supported in this version"),
            "{}",
            check.detail
        );
        assert!(failing(&report).is_empty());
    }
}

#[test]
fn an_unsupported_input_does_not_hide_a_failure() {
    let vector = case("R-005");
    let mut inputs = Inputs::new(&vector.bundle);
    inputs.policy_document = Some(b"{}");
    let report = verify_receipt(&vector.receipt, &inputs, &vector.options);
    assert_eq!(report.result, Result3::Invalid);
    assert_eq!(report.code(), Some(Code::SigInvalid));
}

#[test]
fn the_authorization_receipt_has_no_decision_signer_and_the_issuer_asserts_the_decision() {
    let vector = load("fixtures/authorization-receipt-with-mandate");
    let report = run(&vector);
    assert_eq!(report.result, Result3::Valid, "{:?}", report.checks);
    let asserted = report.asserted_by.as_ref().expect("asserted_by");
    assert_eq!(asserted.decision, ISSUER);
    let check = step(&report, "decision_signer");
    assert_eq!(check.status, CheckStatus::Skipped);
    assert_eq!(check.code, None);
    assert_eq!(
        report.warnings(),
        [Code::StatusUnknown, Code::InclusionUnknown]
    );
}

#[test]
fn the_clock_of_the_trust_bundle_is_checked_before_it_is_used() {
    let mut vector = case("R-001");
    vector.options.now = BUNDLE_EXP + 1;
    let report = run(&vector);
    assert_eq!(report.result, Result3::Invalid);
    assert_eq!(failing(&report), [("trust_bundle", Code::TimeExp)]);
    assert_eq!(
        report.exit_code(),
        4,
        "a bundle that is not current is a trust error"
    );

    vector.options.historical = true;
    let report = run(&vector);
    assert_eq!(report.result, Result3::Valid);
    assert_eq!(
        warned(&report),
        [
            ("trust_bundle", Code::BundleExpired),
            ("time", Code::Expired)
        ]
    );

    let mut vector = case("R-001");
    vector.options.now = BUNDLE_IAT - 301;
    let report = run(&vector);
    assert_eq!(failing(&report), [("trust_bundle", Code::TimeIatFuture)]);
    assert_eq!(report.exit_code(), 4);
    vector.options.historical = true;
    assert_eq!(
        run(&vector).exit_code(),
        4,
        "a bundle from the future is never accepted"
    );
}

#[test]
fn a_receipt_that_fails_before_the_bundle_is_used_keeps_its_own_code() {
    let mut vector = case("R-004");
    vector.options.now = BUNDLE_EXP + 1;
    assert_eq!(run(&vector).code(), Some(Code::ReasonRequired));
}

#[test]
fn min_pq_from_override_is_a_date() {
    let mut vector = case("R-001");
    vector.options.min_pq_from_override = Date::new(2026, 11, 1);
    assert_eq!(run(&vector).result, Result3::Valid);
    vector.options.min_pq_from_override = Date::new(2100, 1, 1);
    assert_eq!(run(&vector).result, Result3::Valid);
}

#[test]
fn the_report_is_json_with_a_fixed_key_order() {
    let json = accepted("R-001").to_json();
    let mut at = 0;
    for key in [
        "\"result\":",
        ",\"checks\":",
        ",\"asserted_by\":",
        ",\"claims\":",
        ",\"status\":",
        ",\"transparency\":",
        ",\"profile\":",
    ] {
        let found = json[at..]
            .find(key)
            .unwrap_or_else(|| panic!("{key} comes after position {at}"));
        at += found + key.len();
    }
    assert!(json.starts_with("{\"result\":\"valid\",\"checks\":[{\"id\":\"envelope\""));
    assert!(json.ends_with(",\"profile\":\"glemo-receipt/1.0\"}"));
    let parsed: Value = serde_json::from_str(&json).expect("the report is JSON");
    assert_eq!(parsed["asserted_by"]["evidence"], ISSUER);
    let failed = report("R-005").to_json();
    let parsed: Value = serde_json::from_str(&failed).expect("the report is JSON");
    assert_eq!(parsed["result"], "invalid");
    assert!(parsed["asserted_by"].is_null());
}

#[test]
fn verification_is_deterministic() {
    for id in ["R-001", "R-005", "R-019", "R-034", "R-047"] {
        let vector = case(id);
        assert_eq!(run(&vector).to_json(), run(&vector).to_json(), "{id}");
    }
}

#[test]
fn no_input_makes_the_verifier_panic() {
    let vector = case("R-034");
    let bundle = &vector.bundle;
    let inputs = Inputs::new(bundle);
    for length in (0..vector.receipt.len()).step_by(37) {
        let report = verify_receipt(&vector.receipt[..length], &inputs, &vector.options);
        assert_ne!(report.result, Result3::Valid, "{length}");
    }
    for position in (0..vector.receipt.len()).step_by(53) {
        for flip in [0x01, 0x20, 0x80] {
            let mut bytes = vector.receipt.clone();
            bytes[position] ^= flip;
            let _ = verify_receipt(&bytes, &inputs, &vector.options);
        }
    }
    for garbage in [
        &b""[..],
        b"{}",
        b"[]",
        b"null",
        b"\xff\xfe",
        b"{\"payload\":1}",
    ] {
        assert_eq!(
            verify_receipt(garbage, &inputs, &vector.options).result,
            Result3::Invalid
        );
    }
}

fn claims_of(report: &Report) -> Value {
    serde_json::from_str::<Value>(&report.to_json()).expect("JSON")["claims"].clone()
}

fn without_header(receipt: &[u8]) -> Vec<u8> {
    let mut object: Value = serde_json::from_slice(receipt).expect("a receipt");
    object["signatures"][0]
        .as_object_mut()
        .expect("a signature")
        .remove("header");
    serde_json::to_vec(&object).expect("JSON")
}

#[test]
fn the_claims_have_the_same_shape_with_or_without_disclosures() {
    let vector = case("R-001");
    let mut empty = case("R-001");
    empty.receipt = with_header_disclosures(&vector.receipt, &[]);
    let mut absent = case("R-001");
    absent.receipt = without_header(&vector.receipt);
    for (name, case) in [("empty list", &empty), ("no header", &absent)] {
        let report = run(case);
        assert_eq!(report.result, Result3::Valid, "{name}");
        let claims = claims_of(&report);
        assert!(claims.get("_sd").is_none(), "{name}: _sd");
        assert!(claims.get("_sd_alg").is_none(), "{name}: _sd_alg");
        assert!(claims.get("sub").is_none(), "{name}: nothing is disclosed");
        let selector = &claims["evidence"][0]["selectors"][0];
        assert!(
            selector.get("_sd").is_none() && selector.get("value").is_none(),
            "{name}"
        );
    }
    let disclosed = claims_of(&run(&vector));
    let withheld = claims_of(&run(&empty));
    let strip = |mut claims: Value| {
        claims.as_object_mut().expect("an object").remove("sub");
        for source in claims["evidence"].as_array_mut().expect("evidence") {
            for selector in source["selectors"].as_array_mut().expect("selectors") {
                selector
                    .as_object_mut()
                    .expect("a selector")
                    .remove("value");
            }
        }
        claims
    };
    assert_eq!(strip(disclosed), strip(withheld.clone()));
    assert_eq!(strip(withheld.clone()), withheld);
}

/// Every single-bit flip of the unprotected header of R-001 is either rejected or turns the name of the `header` or of
/// its `disclosures` member into another name, which is the holder withholding the disclosures; no flip discloses
/// another value, and none leaves the disclosures applied with different content.
#[test]
fn every_single_bit_flip_of_the_unprotected_header_is_rejected_or_an_equivalence() {
    let vector = case("R-001");
    let baseline = claims_of(&run(&vector));
    let mut withheld_case = case("R-001");
    withheld_case.receipt = with_header_disclosures(&vector.receipt, &[]);
    let withheld = claims_of(&run(&withheld_case));
    assert_ne!(baseline, withheld);

    let start = vector
        .receipt
        .windows(10)
        .position(|window| window == b"\"header\":{")
        .expect("the header")
        + 9;
    let end = start
        + vector.receipt[start..]
            .iter()
            .position(|byte| *byte == b'}')
            .expect("the end of the header");
    let (mut rejected, mut applied, mut dropped) = (0, 0, 0);
    let mut copy = case("R-001");
    for position in start..=end {
        for bit in 0..8 {
            let mut bytes = vector.receipt.clone();
            bytes[position] ^= 1 << bit;
            copy.receipt = bytes;
            let report = run(&copy);
            if report.result != Result3::Valid {
                rejected += 1;
                continue;
            }
            let claims = claims_of(&report);
            match step(&report, "disclosures").status {
                CheckStatus::Pass => {
                    assert_eq!(claims, baseline, "{position}:{bit} discloses other values");
                    applied += 1;
                }
                CheckStatus::Skipped => {
                    assert_eq!(claims, withheld, "{position}:{bit} is not a withholding");
                    assert!(
                        (start + 2..=start + 12).contains(&position),
                        "{position}:{bit} is not in the letters of the member name disclosures"
                    );
                    dropped += 1;
                }
                other => panic!("{position}:{bit}: {other:?}"),
            }
        }
    }
    let name = start - 8..start - 2;
    assert_eq!(&vector.receipt[name.clone()], b"header");
    for position in name {
        for bit in 0..8 {
            let mut bytes = vector.receipt.clone();
            bytes[position] ^= 1 << bit;
            copy.receipt = bytes;
            let report = run(&copy);
            if report.result == Result3::Valid {
                assert_eq!(claims_of(&report), withheld, "{position}:{bit}");
                dropped += 1;
            } else {
                rejected += 1;
            }
        }
    }
    assert!(rejected > 1_000, "{rejected}");
    assert!(
        dropped > 0,
        "a flip of a member name withholds the disclosures"
    );
    println!("rejected {rejected}, withheld {dropped}, applied {applied}");
}
