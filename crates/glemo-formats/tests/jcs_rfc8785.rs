//! RFC 8785 serialization and the canonical payload check of profile section 3.2, step 3.

extern crate alloc;

use alloc::collections::BTreeMap;
use alloc::string::{String, ToString};
use alloc::vec::Vec;
use glemo_formats::FormatError;
use glemo_formats::jcs;
use glemo_formats::json::{self, Integer, Value};
use std::fs;

const MAX_SAFE: i64 = 9_007_199_254_740_991;

fn read(path: &str) -> Vec<u8> {
    fs::read(concat!(env!("CARGO_MANIFEST_DIR"), "/").to_string() + path).expect("the file exists")
}

fn vector(path: &str) -> Vec<u8> {
    read(&("../../vectors/TV-C/".to_string() + path))
}

fn canonical(text: &str) -> String {
    let value = json::parse(text.as_bytes()).expect("valid input");
    String::from_utf8(jcs::to_vec(&value)).expect("JCS output is UTF-8")
}

fn int(n: i64) -> Value {
    Value::Int(Integer::new(n).expect("within the safe range"))
}

fn object(entries: &[(&str, Value)]) -> Value {
    let mut map = BTreeMap::new();
    for (key, value) in entries {
        map.insert((*key).to_string(), value.clone());
    }
    Value::Object(map)
}

#[test]
fn sorts_keys_by_utf16_code_units() {
    let payload = vector("C-001/input/payload.json");
    let expected = vector("C-001/expected/canonical.json");
    let value = json::parse(&payload).expect("valid");
    assert_eq!(jcs::to_vec(&value), expected);
    assert_eq!(jcs::parse_canonical(&expected), Ok(value));
}

#[test]
fn utf16_order_differs_from_utf8_order_for_astral_keys() {
    let output =
        canonical("{\"\u{fb33}\":1,\"\u{1f600}\":2,\"\u{e000}\":3,\"\u{ffff}\":4,\"\u{10000}\":5}");
    assert_eq!(
        output,
        "{\"\u{10000}\":5,\"\u{1f600}\":2,\"\u{e000}\":3,\"\u{fb33}\":1,\"\u{ffff}\":4}"
    );
}

#[test]
fn matches_rfc_8785_section_3_2_3_sorting_example() {
    let input = "{\"\\u20ac\":\"Euro Sign\",\"\\r\":\"Carriage Return\",\"\\ufb33\":\"Hebrew Letter Dalet With Dagesh\",\
        \"1\":\"One\",\"\\ud83d\\ude00\":\"Emoji: Grinning Face\",\"\\u0080\":\"Control\",\"\\u00f6\":\"Latin Small Letter O With Diaeresis\"}";
    let expected = "{\"\\r\":\"Carriage Return\",\"1\":\"One\",\"\u{80}\":\"Control\",\"\u{f6}\":\"Latin Small Letter O With Diaeresis\",\
        \"\u{20ac}\":\"Euro Sign\",\"\u{1f600}\":\"Emoji: Grinning Face\",\"\u{fb33}\":\"Hebrew Letter Dalet With Dagesh\"}";
    assert_eq!(canonical(input), expected);
}

#[test]
fn escapes_control_characters_like_json_stringify() {
    let short = [
        (0x08_u32, "\\b"),
        (0x09, "\\t"),
        (0x0a, "\\n"),
        (0x0c, "\\f"),
        (0x0d, "\\r"),
    ];
    for code in 0_u32..0x20 {
        let ch = char::from_u32(code).expect("a scalar value");
        let value = Value::String(ch.to_string());
        let expected = short
            .iter()
            .find(|(c, _)| *c == code)
            .map_or_else(|| format!("\"\\u{code:04x}\""), |(_, s)| format!("\"{s}\""));
        assert_eq!(
            String::from_utf8(jcs::to_vec(&value)).expect("UTF-8"),
            expected,
            "U+{code:04X}"
        );
    }
}

#[test]
fn escapes_only_quote_backslash_and_controls() {
    assert_eq!(canonical(r#""a\"b\\c\/d""#), r#""a\"b\\c/d""#);
    let raw = "\u{7f}\u{80}\u{9f}\u{2028}\u{2029}\u{ffff}\u{e9}</script>";
    let value = Value::String(raw.to_string());
    assert_eq!(
        String::from_utf8(jcs::to_vec(&value)).expect("UTF-8"),
        format!("\"{raw}\"")
    );
}

#[test]
fn serializes_scalars_and_containers_without_whitespace() {
    assert_eq!(jcs::to_vec(&Value::Null), b"null");
    assert_eq!(jcs::to_vec(&Value::Bool(true)), b"true");
    assert_eq!(jcs::to_vec(&Value::Bool(false)), b"false");
    assert_eq!(jcs::to_vec(&Value::Array(Vec::new())), b"[]");
    assert_eq!(jcs::to_vec(&Value::Object(BTreeMap::new())), b"{}");
    assert_eq!(
        jcs::to_vec(&Value::Array(Vec::from([
            int(1),
            Value::Null,
            Value::Array(Vec::new()),
            object(&[("b", int(2)), ("a", int(1))]),
        ]))),
        br#"[1,null,[],{"a":1,"b":2}]"#
    );
}

#[test]
fn serializes_integers_in_plain_decimal() {
    for (value, expected) in [
        (0, "0"),
        (1, "1"),
        (-1, "-1"),
        (10, "10"),
        (1_000_000_000_000, "1000000000000"),
        (MAX_SAFE, "9007199254740991"),
        (-MAX_SAFE, "-9007199254740991"),
    ] {
        assert_eq!(jcs::to_vec(&int(value)), expected.as_bytes());
    }
}

#[test]
fn rejects_noncanonical_payload() {
    let payload = vector("C-005/input/payload.json");
    assert_eq!(vector("C-005/expected/error"), b"E_CANON\n");
    assert!(json::parse(&payload).is_ok(), "the payload is valid JSON");
    assert_eq!(
        jcs::parse_canonical(&payload),
        Err(FormatError::NotCanonical)
    );

    for text in [
        r#"{"b":1,"a":2}"#,
        r#"{"a": 1}"#,
        r#"{"a":1} "#,
        "{\"a\":1}\n",
        " {\"a\":1}",
        r#"[1, 2]"#,
        "{\"a\" :1}",
        r#""\u00e9""#,
        r#""\u00E9""#,
        r#""\/""#,
        r#""\u0041""#,
        r#""\u000A""#,
        r#""\u007f""#,
        r#""\ud83d\ude00""#,
        r#""\u0008""#,
        r#"{"\u0061":1}"#,
    ] {
        assert_eq!(
            jcs::parse_canonical(text.as_bytes()),
            Err(FormatError::NotCanonical),
            "{text}"
        );
    }
}

#[test]
fn accepts_canonical_payload_and_returns_its_value() {
    for text in [
        r#"{"a":1,"b":[true,false,null],"c":{"d":"e"}}"#,
        "\"\u{e9}\"",
        r#""\n\r\t\b\f\u0001""#,
        "[]",
        "{}",
        "0",
        "-9007199254740991",
        "\"\u{1f600}\"",
    ] {
        let value =
            jcs::parse_canonical(text.as_bytes()).unwrap_or_else(|e| panic!("{text}: {e:?}"));
        assert_eq!(jcs::to_vec(&value), text.as_bytes());
    }
}

#[test]
fn parse_canonical_keeps_the_strict_json_errors() {
    assert_eq!(
        jcs::parse_canonical(br#"{"a":1,"a":2}"#),
        Err(FormatError::DuplicateKey)
    );
    assert_eq!(jcs::parse_canonical(b"1.5"), Err(FormatError::NotInteger));
    assert_eq!(
        jcs::parse_canonical(b"9007199254740992"),
        Err(FormatError::IntegerRange)
    );
    assert_eq!(jcs::parse_canonical(b"{"), Err(FormatError::Json));
}

#[test]
fn accepts_int_limits_canonically() {
    let payload = vector("C-002/input/payload.json");
    let expected = vector("C-002/expected/canonical.json");
    let value = json::parse(&payload).expect("valid");
    assert_eq!(jcs::to_vec(&value), expected);
    assert_eq!(jcs::parse_canonical(&expected), Ok(value));
}

#[test]
fn matches_cyberphone_testdata() {
    for name in ["arrays", "french", "unicode", "weird"] {
        let input = read(&format!("tests/data/cyberphone/input/{name}.json"));
        let output = read(&format!("tests/data/cyberphone/output/{name}.json"));
        let value = json::parse(&input).unwrap_or_else(|e| panic!("{name}: {e:?}"));
        assert_eq!(jcs::to_vec(&value), output, "{name}");
        assert_eq!(jcs::parse_canonical(&output), Ok(value), "{name}");
    }
}

#[test]
fn matches_cyberphone_testdata_integer_variants() {
    for name in ["structures", "values"] {
        let input = read(&format!("tests/data/cyberphone/derived/input/{name}.json"));
        let output = read(&format!("tests/data/cyberphone/derived/output/{name}.json"));
        let value = json::parse(&input).unwrap_or_else(|e| panic!("{name}: {e:?}"));
        assert_eq!(jcs::to_vec(&value), output, "{name}");
    }
}

#[test]
fn rejects_the_cyberphone_inputs_that_contain_floats() {
    for name in ["structures", "values"] {
        let input = read(&format!("tests/data/cyberphone/input/{name}.json"));
        assert_eq!(json::parse(&input), Err(FormatError::NotInteger), "{name}");
    }
}
