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

fn key_binding_status(options: &VerifyOptions) -> CheckStatus {
    let report = verify_receipt(P_007_RECEIPT, &Inputs::new(receipt_bundle()), options);
    report
        .checks
        .iter()
        .find(|check| check.id == "key_binding")
        .expect("the key binding check")
        .status
}

#[test]
fn the_option_sets_are_four_and_exactly_one_reaches_a_passing_key_binding() {
    let sets = option_sets();
    assert_eq!(sets.len(), 4);
    let presentation = presentation_options();
    let with_expectations: Vec<&VerifyOptions> = sets
        .iter()
        .filter(|options| options.expected_aud.is_some() && options.expected_nonce.is_some())
        .collect();
    assert_eq!(
        with_expectations.len(),
        1,
        "one set names an audience and a nonce"
    );
    let set = with_expectations[0];
    assert_eq!(set.expected_aud, presentation.expected_aud);
    assert_eq!(set.expected_nonce, presentation.expected_nonce);
    assert!(!set.i_am_audience);
    assert_eq!(set.now, RECEIPT_NOW);

    let passing = sets
        .iter()
        .filter(|options| key_binding_status(options) == CheckStatus::Pass)
        .count();
    assert_eq!(passing, 1, "P-007 passes step 9 under one set");
    assert_eq!(key_binding_status(set), CheckStatus::Pass);
    for other in sets.iter().filter(|options| options.expected_aud.is_none()) {
        assert_eq!(
            key_binding_status(other),
            CheckStatus::Fail,
            "the other sets stop here"
        );
    }
    let report = verify_receipt(P_007_RECEIPT, &Inputs::new(receipt_bundle()), set);
    assert_eq!(report.result, Result3::Valid);
}

#[test]
fn the_receipt_target_iterates_the_option_sets_of_the_library_and_no_set_of_its_own() {
    assert!(TARGET.contains("option_sets()"));
    assert!(!TARGET.contains("VerifyOptions::new"));
    assert!(!TARGET.contains("presentation_options"));
}
