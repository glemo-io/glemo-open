//! Strict JSON parsing: profile section 1.6 allows only integers with absolute value below 2^53 and no ambiguity.

extern crate alloc;

use alloc::collections::BTreeMap;
use alloc::string::{String, ToString};
use alloc::vec::Vec;
use glemo_formats::FormatError;
use glemo_formats::json::{self, Value};
use std::fs;

const MAX_SAFE: i64 = 9_007_199_254_740_991;

fn vector(path: &str) -> Vec<u8> {
    fs::read(concat!(env!("CARGO_MANIFEST_DIR"), "/../../vectors/TV-C/").to_string() + path)
        .expect("the vector file exists")
}

fn parse(text: &str) -> Result<Value, FormatError> {
    json::parse(text.as_bytes())
}

#[test]
fn rejects_duplicate_keys() {
    assert_eq!(parse(r#"{"a":1,"a":2}"#), Err(FormatError::DuplicateKey));
    assert_eq!(parse(r#"{"a":1,"a":1}"#), Err(FormatError::DuplicateKey));
    assert_eq!(
        parse(r#"{"x":{"y":[{"a":1,"b":2,"a":3}]}}"#),
        Err(FormatError::DuplicateKey)
    );
    assert_eq!(
        parse(r#"{"a":1,"\u0061":2}"#),
        Err(FormatError::DuplicateKey),
        "keys are compared after unescaping"
    );
    assert_eq!(parse(r#"{"":1,"":2}"#), Err(FormatError::DuplicateKey));
}

#[test]
fn equal_keys_in_different_objects_are_not_duplicates() {
    let value = parse(r#"[{"a":1},{"a":2},{"b":{"a":3}}]"#).expect("distinct objects");
    assert!(matches!(value, Value::Array(items) if items.len() == 3));
}

#[test]
fn keys_that_differ_only_in_unicode_normalization_are_distinct() {
    let value = parse("{\"\u{e9}\":1,\"e\u{301}\":2}").expect("two distinct keys");
    let Value::Object(map) = value else {
        panic!("an object")
    };
    assert_eq!(map.len(), 2);
}

#[test]
fn rejects_float() {
    let payload = vector("C-004/input/payload.json");
    assert_eq!(vector("C-004/expected/error"), b"E_CANON\n");
    assert_eq!(json::parse(&payload), Err(FormatError::NotInteger));

    for text in [
        "1.0",
        "1.5",
        "-0.5",
        "0.0",
        "1e2",
        "1E2",
        "1e-2",
        "2.5e+3",
        "-0",
        "[1,2.5]",
        r#"{"a":{"b":[2E1]}}"#,
        "18446744073709551616",
        "-9223372036854775809",
    ] {
        assert_eq!(parse(text), Err(FormatError::NotInteger), "{text}");
    }
}

#[test]
fn rejects_int_2_pow_53() {
    let payload = vector("C-003/input/payload.json");
    assert_eq!(vector("C-003/expected/error"), b"E_CANON\n");
    assert_eq!(json::parse(&payload), Err(FormatError::IntegerRange));

    for text in [
        "9007199254740992",
        "-9007199254740992",
        "9007199254740993",
        "-9007199254740993",
        "9223372036854775807",
        "-9223372036854775808",
        "9223372036854775808",
        "18446744073709551615",
        r#"{"deep":[[{"n":9007199254740992}]]}"#,
    ] {
        assert_eq!(parse(text), Err(FormatError::IntegerRange), "{text}");
    }
}

#[test]
fn accepts_int_limits() {
    let payload = vector("C-002/input/payload.json");
    let value = json::parse(&payload).expect("the limits are accepted");
    let Value::Object(map) = value else {
        panic!("an object")
    };
    assert_eq!(map.get("max"), Some(&Value::Int(MAX_SAFE)));
    assert_eq!(map.get("min"), Some(&Value::Int(-MAX_SAFE)));
    assert_eq!(map.get("zero"), Some(&Value::Int(0)));

    assert_eq!(parse("9007199254740991"), Ok(Value::Int(MAX_SAFE)));
    assert_eq!(parse("-9007199254740991"), Ok(Value::Int(-MAX_SAFE)));
    assert_eq!(parse("1"), Ok(Value::Int(1)));
    assert_eq!(parse("-1"), Ok(Value::Int(-1)));
    assert_eq!(parse("0"), Ok(Value::Int(0)));
}

#[test]
fn parses_every_value_kind() {
    let value = parse(
        r#" {"s":"x\n\u00e9\ud83d\ude00","n":null,"t":true,"f":false,"i":-7,"a":[1,[2],{}]} "#,
    )
    .expect("valid");
    let mut expected = BTreeMap::new();
    expected.insert(
        "s".to_string(),
        Value::String("x\n\u{e9}\u{1f600}".to_string()),
    );
    expected.insert("n".to_string(), Value::Null);
    expected.insert("t".to_string(), Value::Bool(true));
    expected.insert("f".to_string(), Value::Bool(false));
    expected.insert("i".to_string(), Value::Int(-7));
    expected.insert(
        "a".to_string(),
        Value::Array(Vec::from([
            Value::Int(1),
            Value::Array(Vec::from([Value::Int(2)])),
            Value::Object(BTreeMap::new()),
        ])),
    );
    assert_eq!(value, Value::Object(expected));
}

#[test]
fn rejects_malformed_json() {
    let cases: [&[u8]; 24] = [
        b"",
        b"   ",
        b"{",
        b"[1,]",
        b"{\"a\":1,}",
        b"{} x",
        b"{}{}",
        b"01",
        b"+1",
        b"1.",
        b".5",
        b"NaN",
        b"Infinity",
        b"-Infinity",
        b"nul",
        b"'a'",
        b"{a:1}",
        b"\"unterminated",
        b"\"a\x01b\"",
        b"\"\\ud800\"",
        b"\"\\udc00\"",
        b"\"\\x41\"",
        b"[1 2]",
        b"// comment\n1",
    ];
    for case in cases {
        assert!(
            matches!(json::parse(case), Err(FormatError::Json)),
            "{:?}",
            String::from_utf8_lossy(case)
        );
    }
}

#[test]
fn rejects_invalid_utf8_and_byte_order_mark() {
    assert_eq!(json::parse(b"\"\xff\""), Err(FormatError::Json));
    assert_eq!(json::parse(b"\"\xc0\xaf\""), Err(FormatError::Json));
    assert_eq!(json::parse(b"\"\xed\xa0\x80\""), Err(FormatError::Json));
    assert_eq!(json::parse(b"\xef\xbb\xbf{}"), Err(FormatError::Json));
}

#[test]
fn bounds_nesting_depth() {
    let nested = |depth: usize| "[".repeat(depth) + &"]".repeat(depth);
    assert!(json::parse(nested(100).as_bytes()).is_ok());
    assert_eq!(json::parse(nested(1000).as_bytes()), Err(FormatError::Json));
    let objects = |depth: usize| "{\"a\":".repeat(depth) + "1" + &"}".repeat(depth);
    assert!(json::parse(objects(100).as_bytes()).is_ok());
    assert_eq!(
        json::parse(objects(1000).as_bytes()),
        Err(FormatError::Json)
    );
}

#[test]
fn surrounding_whitespace_is_allowed_and_inner_structure_is_kept() {
    assert_eq!(parse(" \t\r\n[ ]\n"), Ok(Value::Array(Vec::new())));
    assert_eq!(parse("\"\""), Ok(Value::String(String::new())));
}
