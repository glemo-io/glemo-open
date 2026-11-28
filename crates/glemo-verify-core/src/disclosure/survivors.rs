//! Tests that were added because a mutant of `cargo mutants` survived: each names the rule that the mutant dropped.

use super::*;
use alloc::borrow::ToOwned;
use alloc::vec;

const SALT: &str = "c2FsdHNhbHRzYWx0c2FsdA";

fn disclose(name: Option<&str>, value: &str) -> (String, String) {
    let array = match name {
        Some(name) => format!(r#"["{SALT}","{name}",{value}]"#),
        None => format!(r#"["{SALT}",{value}]"#),
    };
    let text = base64url::encode(array.as_bytes());
    let digest = base64url::encode(&Sha256::digest(text.as_bytes()));
    (text, digest)
}

fn parsed(text: &str) -> Value {
    json::parse(text.as_bytes()).expect("JSON")
}

fn run(texts: &[&str]) -> Run {
    let mut disclosures = BTreeMap::new();
    for text in texts {
        let (digest, disclosure, _) = read(text).ok().expect("a disclosure");
        disclosures.insert(digest, disclosure);
    }
    Run {
        disclosures,
        used: BTreeSet::new(),
        top: Vec::new(),
    }
}

fn rebuilt(root: &str, texts: &[&str]) -> Result<Value, Rejection> {
    run(texts).rebuild(&parsed(root), Site::Top, 1)
}

fn refused(root: &str, texts: &[&str]) -> Rejection {
    match rebuilt(root, texts) {
        Ok(value) => panic!("accepted: {value:?}"),
        Err(rejection) => rejection,
    }
}

fn nested_value(containers: usize, array: bool) -> Value {
    let mut value = Value::Null;
    for _ in 0..containers {
        value = if array {
            Value::Array(vec![value])
        } else {
            Value::Object(BTreeMap::from([("a".to_owned(), value)]))
        };
    }
    value
}

fn nested_text(containers: usize, array: bool) -> String {
    let (open, close) = if array { ("[", "]") } else { ("{\"a\":", "}") };
    format!(
        "{}null{}",
        open.repeat(containers),
        close.repeat(containers)
    )
}

#[test]
fn the_payload_may_nest_32_containers_and_not_33() {
    for array in [false, true] {
        let value = nested_value(32, array);
        assert!(run(&[]).rebuild(&value, Site::Other, 1).is_ok());
        let value = nested_value(33, array);
        let error = run(&[])
            .rebuild(&value, Site::Other, 1)
            .expect_err("too deep");
        assert_eq!(error.code, Code::Parse);
    }
}

#[test]
fn a_member_of_the_payload_is_one_level_below_its_object() {
    let inside = |containers| {
        let root = Value::Object(BTreeMap::from([(
            "x".to_owned(),
            nested_value(containers, false),
        )]));
        run(&[]).rebuild(&root, Site::Top, 1)
    };
    assert!(inside(31).is_ok());
    assert_eq!(inside(32).expect_err("too deep").code, Code::Parse);
}

#[test]
fn a_disclosed_value_is_one_level_below_the_selector_that_lists_its_digest() {
    for array in [false, true] {
        let outcome = |containers| {
            let (text, digest) = disclose(Some("value"), &nested_text(containers, array));
            let root = format!(
                r#"{{"evidence":[{{"selectors":[{{"type":"integer","_sd":["{digest}"]}}]}}]}}"#
            );
            refused(&root, &[&text]).code
        };
        assert_eq!(
            outcome(27),
            Code::Schema,
            "a container is a scalar's only way out"
        );
        assert_eq!(outcome(28), Code::Parse);
    }
}

#[test]
fn a_placeholder_is_an_object_with_the_single_member_three_dots() {
    assert_eq!(placeholder(&parsed(r#"{"...":"d"}"#)), Some("d"));
    assert_eq!(placeholder(&parsed(r#"{"...":"d","x":1}"#)), None);
    assert_eq!(placeholder(&parsed(r#"{"...":1}"#)), None);
    assert_eq!(placeholder(&parsed(r#"{"x":"d"}"#)), None);
    assert_eq!(placeholder(&parsed(r#"["d"]"#)), None);
}

#[test]
fn only_the_claims_the_profile_names_are_disclosable_at_the_top_level() {
    for name in ["iss", "kind", "decision", "evidence", "x"] {
        let (text, digest) = disclose(Some(name), "1");
        let root = format!(r#"{{"_sd":["{digest}"]}}"#);
        let error = refused(&root, &[&text]);
        assert_eq!(error.code, Code::Schema, "{name}");
        assert!(
            error.detail.starts_with(name)
                && error.detail.contains("not a selectively disclosable"),
            "{name}: {}",
            error.detail
        );
    }
    for name in TOP_LEVEL_DISCLOSABLE {
        let (text, digest) = disclose(Some(name), "1");
        let root = format!(r#"{{"_sd":["{digest}"]}}"#);
        assert!(rebuilt(&root, &[&text]).is_ok(), "{name}");
    }
}

fn selector(kind: &str, value: &str) -> Result<Value, Rejection> {
    let (text, digest) = disclose(Some("value"), value);
    let root =
        format!(r#"{{"evidence":[{{"selectors":[{{"type":"{kind}","_sd":["{digest}"]}}]}}]}}"#);
    rebuilt(&root, &[&text])
}

#[test]
fn a_selector_discloses_a_value_of_its_type() {
    for (kind, value) in [
        ("integer", "5"),
        ("string", r#""x""#),
        ("boolean", "true"),
        ("boolean", "false"),
        ("null", "null"),
        ("a-later-type", "5"),
        ("a-later-type", r#""x""#),
    ] {
        assert!(selector(kind, value).is_ok(), "{kind} {value}");
    }
    for (kind, value) in [
        ("integer", r#""x""#),
        ("integer", "true"),
        ("integer", "null"),
        ("string", "5"),
        ("string", "true"),
        ("string", "null"),
        ("boolean", "5"),
        ("boolean", r#""x""#),
        ("boolean", "null"),
        ("null", "5"),
        ("null", r#""x""#),
        ("null", "true"),
    ] {
        let error = selector(kind, value).expect_err("a value of another type");
        assert_eq!(error.code, Code::Schema, "{kind} {value}");
        assert!(
            error.detail.contains("type of its selector"),
            "{}",
            error.detail
        );
    }
    for kind in ["integer", "string", "boolean", "null", "a-later-type"] {
        let error = selector(kind, "[1]").expect_err("not a scalar");
        assert_eq!(error.code, Code::Schema, "{kind}");
        assert!(
            error.detail.contains("discloses a scalar"),
            "{}",
            error.detail
        );
        let error = selector(kind, r#"{"a":1}"#).expect_err("not a scalar");
        assert!(
            error.detail.contains("discloses a scalar"),
            "{}",
            error.detail
        );
    }
}

#[test]
fn a_selector_discloses_only_its_value() {
    let (text, digest) = disclose(Some("other"), "1");
    let root =
        format!(r#"{{"evidence":[{{"selectors":[{{"type":"integer","_sd":["{digest}"]}}]}}]}}"#);
    let error = refused(&root, &[&text]);
    assert_eq!(error.code, Code::Schema);
    assert!(error.detail.contains("only its value"), "{}", error.detail);
}

#[test]
fn a_disclosure_in_an_object_that_is_neither_the_top_nor_a_selector_is_refused() {
    let (text, digest) = disclose(Some("value"), "1");
    let root = format!(r#"{{"policy":{{"_sd":["{digest}"]}}}}"#);
    assert_eq!(refused(&root, &[&text]).code, Code::Schema);
}
