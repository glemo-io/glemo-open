use super::*;
use glemo_formats::json::{self, Integer, Value};
use glemo_verify_core::{CheckStatus, Inputs, Result3, verify_receipt};

const P_007_RECEIPT: &[u8] = include_bytes!("../../vectors/TV-P/P-007/input/receipt.json");
const P_007_OPTIONS: &[u8] = include_bytes!("../../vectors/TV-P/P-007/input/options.json");
const TARGET: &str = include_str!("../fuzz_targets/verify_receipt.rs");

fn member(options: &Value, name: &str) -> Value {
    let Value::Object(members) = options else {
        panic!("the options of P-007 are an object");
    };
    members
        .get(name)
        .unwrap_or_else(|| panic!("{name} in the options of P-007"))
        .clone()
}

#[test]
fn the_presentation_options_are_the_expectations_of_vector_p_007() {
    let file = json::parse(P_007_OPTIONS).expect("the options of P-007 are JSON");
    let options = presentation_options();
    assert_eq!(
        Some(member(&file, "expected_aud")),
        options.expected_aud.map(Value::String)
    );
    assert_eq!(
        Some(member(&file, "expected_nonce")),
        options.expected_nonce.map(Value::String)
    );
    let now = Integer::new(i64::try_from(RECEIPT_NOW).expect("a small time")).expect("in range");
    assert_eq!(member(&file, "now"), Value::Int(now));
    assert_eq!(options.now, RECEIPT_NOW);
    assert!(!options.i_am_audience);
}

#[test]
fn p_007_reaches_a_passing_key_binding_under_the_presentation_options() {
    let inputs = Inputs::new(receipt_bundle());
    let report = verify_receipt(P_007_RECEIPT, &inputs, &presentation_options());
    let binding = report
        .checks
        .iter()
        .find(|check| check.id == "key_binding")
        .expect("the key binding check");
    assert_eq!(binding.status, CheckStatus::Pass, "{}", binding.detail);
    assert_eq!(report.result, Result3::Valid);

    let operational = verify_receipt(P_007_RECEIPT, &inputs, &VerifyOptions::new(RECEIPT_NOW));
    let stopped = operational
        .checks
        .iter()
        .find(|check| check.id == "key_binding")
        .expect("the key binding check");
    assert_eq!(
        stopped.status,
        CheckStatus::Fail,
        "the other sets stop here"
    );
}

#[test]
fn the_receipt_target_runs_the_presentation_options() {
    assert!(TARGET.contains("presentation_options()"));
}
