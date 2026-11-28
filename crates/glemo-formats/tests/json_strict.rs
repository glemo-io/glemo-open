//! Strict JSON parsing: profile section 1.6 allows only integers with absolute value below 2^53 and no ambiguity.

extern crate alloc;

use alloc::collections::BTreeMap;
use alloc::string::{String, ToString};
use alloc::vec::Vec;
use glemo_formats::FormatError;
use glemo_formats::json::{self, Integer, Value};
use proptest::prelude::*;
use std::fs;

const MAX_SAFE: i64 = 9_007_199_254_740_991;

fn vector(path: &str) -> Vec<u8> {
    fs::read(concat!(env!("CARGO_MANIFEST_DIR"), "/../../vectors/TV-C/").to_string() + path)
        .expect("the vector file exists")
}

fn int(n: i64) -> Value {
    Value::Int(Integer::new(n).expect("within the safe range"))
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
        "18446744073709551616",
        "-9223372036854775809",
        "99999999999999999999999999999999999999999",
        "-99999999999999999999999999999999999999999",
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
    assert_eq!(map.get("max"), Some(&int(MAX_SAFE)));
    assert_eq!(map.get("min"), Some(&int(-MAX_SAFE)));
    assert_eq!(map.get("zero"), Some(&int(0)));

    assert_eq!(parse("9007199254740991"), Ok(int(MAX_SAFE)));
    assert_eq!(parse("-9007199254740991"), Ok(int(-MAX_SAFE)));
    assert_eq!(parse("1"), Ok(int(1)));
    assert_eq!(parse("-1"), Ok(int(-1)));
    assert_eq!(parse("0"), Ok(int(0)));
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
    expected.insert("i".to_string(), int(-7));
    expected.insert(
        "a".to_string(),
        Value::Array(Vec::from([
            int(1),
            Value::Array(Vec::from([int(2)])),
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
    assert!(json::parse(nested(30).as_bytes()).is_ok());
    assert_eq!(json::parse(nested(1000).as_bytes()), Err(FormatError::Json));
    let objects = |depth: usize| "{\"a\":".repeat(depth) + "1" + &"}".repeat(depth);
    assert!(json::parse(objects(30).as_bytes()).is_ok());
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

#[test]
fn integer_new_accepts_exactly_the_safe_range() {
    assert_eq!(Integer::new(MAX_SAFE).map(Integer::get), Ok(MAX_SAFE));
    assert_eq!(Integer::new(-MAX_SAFE).map(Integer::get), Ok(-MAX_SAFE));
    assert_eq!(Integer::new(0).map(Integer::get), Ok(0));
    assert_eq!(Integer::MAX.get(), MAX_SAFE);
    assert_eq!(Integer::MIN.get(), -MAX_SAFE);
    for n in [
        MAX_SAFE + 1,
        -MAX_SAFE - 1,
        i64::MAX,
        i64::MIN,
        i64::MAX - 1,
        i64::MIN + 1,
    ] {
        assert_eq!(Integer::new(n), Err(FormatError::IntegerRange), "{n}");
        assert_eq!(Integer::try_from(n), Err(FormatError::IntegerRange), "{n}");
    }
}

#[test]
fn integer_converts_from_small_types() {
    assert_eq!(Integer::from(-5_i32).get(), -5);
    assert_eq!(Integer::from(u32::MAX).get(), i64::from(u32::MAX));
    assert_eq!(Integer::from(i32::MIN).get(), i64::from(i32::MIN));
}

proptest! {
    #[test]
    fn integer_literals_are_classified_by_magnitude(
        negative in any::<bool>(),
        digits in "[1-9][0-9]{0,24}",
    ) {
        let text = format!("{}{digits}", if negative { "-" } else { "" });
        let magnitude: u128 = digits.parse().expect("digits fit u128");
        let limit_safe = u128::from(MAX_SAFE.unsigned_abs());
        let expected = if magnitude <= limit_safe {
            let n = i64::try_from(magnitude).expect("safe magnitudes fit i64");
            Ok(int(if negative { -n } else { n }))
        } else {
            Err(FormatError::IntegerRange)
        };
        prop_assert_eq!(parse(&text), expected, "{}", text);
    }
}

#[test]
fn nesting_limit_is_exactly_32_containers() {
    let nested = |depth: usize| "[".repeat(depth) + "1" + &"]".repeat(depth);
    assert!(json::parse(nested(32).as_bytes()).is_ok());
    assert_eq!(json::parse(nested(33).as_bytes()), Err(FormatError::Json));
    let objects = |depth: usize| "{\"a\":".repeat(depth) + "1" + &"}".repeat(depth);
    assert!(json::parse(objects(32).as_bytes()).is_ok());
    assert_eq!(json::parse(objects(33).as_bytes()), Err(FormatError::Json));
}

#[test]
fn decodes_string_escapes() {
    let cases = [
        (r#""\"""#, "\""),
        (r#""\\""#, "\\"),
        (r#""\/""#, "/"),
        (r#""\b\f\n\r\t""#, "\u{8}\u{c}\n\r\t"),
        (r#""\u0041""#, "A"),
        (r#""\u00e9""#, "\u{e9}"),
        (r#""\u00E9""#, "\u{e9}"),
        (r#""\u0000""#, "\0"),
        (r#""\uffff""#, "\u{ffff}"),
        (r#""\ud83d\ude00""#, "\u{1f600}"),
        (r#""\uD83D\uDE00""#, "\u{1f600}"),
        (r#""\ud800\udc00""#, "\u{10000}"),
        (r#""\udbff\udfff""#, "\u{10ffff}"),
        (r#""a\u0062c""#, "abc"),
    ];
    for (text, expected) in cases {
        assert_eq!(
            parse(text),
            Ok(Value::String(expected.to_string())),
            "{text}"
        );
    }
    assert_eq!(
        parse("\"raw \u{e9} \u{1f600} \u{2028} \u{7f} \u{ffff}\""),
        Ok(Value::String(
            "raw \u{e9} \u{1f600} \u{2028} \u{7f} \u{ffff}".to_string()
        ))
    );
}

#[test]
fn a_lone_low_surrogate_escape_is_malformed_wherever_it_appears() {
    for text in [
        r#""a\udc00""#,
        r#""\udfffz""#,
        r#""\udc00\udbff""#,
        r#"["x","\udc00"]"#,
        r#"{"k\udfff":1}"#,
    ] {
        assert_eq!(parse(text), Err(FormatError::Json), "{text}");
        assert!(!json::is_well_formed(text.as_bytes()), "{text}");
    }
}

#[test]
fn rejects_malformed_escapes_and_surrogates() {
    for text in [
        r#""\ud800""#,
        r#""\udbff""#,
        r#""\udc00""#,
        r#""\udfff""#,
        r#""\ud800\u0041""#,
        r#""\ud800\ud800""#,
        r#""\ud800x""#,
        r#""\ud800\n""#,
        r#""\udc00\ud800""#,
        r#""\u12""#,
        r#""\u12G4""#,
        r#""\u+123""#,
        r#""\u""#,
        r#""\U0041""#,
        r#""\a""#,
        r#""\'""#,
        r#""\0""#,
        r#""\x41""#,
        "\"\\",
        "\"\\u004",
    ] {
        assert_eq!(parse(text), Err(FormatError::Json), "{text}");
    }
}

#[test]
fn rejects_what_rfc_8259_does_not_allow() {
    for text in [
        "\u{feff}1",
        "[\u{a0}1]",
        "\u{b}1",
        "\u{c}1",
        "-",
        "--1",
        "-a",
        "01",
        "-01",
        "00",
        "1.",
        "1.e1",
        "1e",
        "1e+",
        ".1",
        "+1",
        "0x10",
        "tru",
        "True",
        "NULL",
        "nul",
        "falsy",
        "[1 2]",
        "[,]",
        "[1,,2]",
        "{,}",
        "{\"a\"}",
        "{\"a\" 1}",
        "{\"a\":}",
        "{1:2}",
        "{\"a\":1 \"b\":2}",
        "{\"a\":1,}",
        "[1]]",
        "[[1]",
        "1 2",
        "\"a\" \"b\"",
        "\"tab\there\"",
        "\"line\nbreak\"",
        "\"nul\u{0}\"",
    ] {
        assert_eq!(parse(text), Err(FormatError::Json), "{text:?}");
    }
}

#[test]
fn reports_the_first_violation_from_left_to_right() {
    assert_eq!(
        parse("[1.5,9007199254740992]"),
        Err(FormatError::NotInteger)
    );
    assert_eq!(
        parse("[9007199254740992,1.5]"),
        Err(FormatError::IntegerRange)
    );
    assert_eq!(parse("[1.5,]"), Err(FormatError::NotInteger));
    assert_eq!(
        parse(r#"{"a":1,"a":2,"b":}"#),
        Err(FormatError::DuplicateKey)
    );
    assert_eq!(
        parse(r#"{"a":1,"a":2,"b":3}"#),
        Err(FormatError::DuplicateKey)
    );
}

#[test]
fn reports_a_duplicate_key_as_soon_as_its_name_is_read() {
    for text in [
        r#"{"a":1,"a":2.5}"#,
        r#"{"a":1,"a":}"#,
        r#"{"a":1,"a":9007199254740992}"#,
        r#"{"a":1,"a" 1}"#,
        r#"{"a":1,"a""#,
        r#"[{"a":1,"a":[1.5]}]"#,
    ] {
        assert_eq!(parse(text), Err(FormatError::DuplicateKey), "{text}");
    }
    assert_eq!(parse(r#"{"a":1.5,"a":1}"#), Err(FormatError::NotInteger));
    assert_eq!(parse(r#"{"a":1,"a"#), Err(FormatError::Json));
}

#[test]
fn classifies_a_number_once_its_lexeme_ends() {
    assert_eq!(parse("9007199254740992.5"), Err(FormatError::NotInteger));
    assert_eq!(
        parse("[99999999999999999999e1]"),
        Err(FormatError::NotInteger)
    );
    assert_eq!(parse("-0.5"), Err(FormatError::NotInteger));
    assert_eq!(parse("01.5"), Err(FormatError::Json));
}

#[test]
fn production_dependencies_do_not_include_a_json_library() {
    let manifest = include_str!("../Cargo.toml");
    let section = manifest
        .split("[dependencies]")
        .nth(1)
        .and_then(|rest| rest.split("\n[").next())
        .expect("the manifest has a dependencies section");
    assert!(!section.contains("serde"), "{section}");
    assert!(section.contains("base64ct"), "{section}");
}

#[test]
fn well_formedness_ignores_the_rules_of_the_profile() {
    for text in [
        "{}",
        "[]",
        "null",
        r#"{"a":1,"a":2}"#,
        r#"{"a":1,"\u0061":2}"#,
        "1.5",
        "-0",
        "1e400",
        "9007199254740992",
        "99999999999999999999999999999999999999999",
        r#"{"a":1.5,"a":9007199254740993}"#,
        " \t\r\n[1.5, {\"a\": 1, \"a\": 2}]\n",
    ] {
        assert!(json::is_well_formed(text.as_bytes()), "{text}");
    }
    let nested = |depth: usize| "[".repeat(depth) + "1.5" + &"]".repeat(depth);
    assert!(json::is_well_formed(nested(32).as_bytes()));
    assert!(!json::is_well_formed(nested(33).as_bytes()));
}

#[test]
fn well_formedness_sees_a_syntax_error_after_a_rule_violation() {
    for text in [
        r#"{"a":1,"a":2,"#,
        r#"{"a":1.5,"b":"#,
        r#"{"a":1,"a""#,
        "[9007199254740993, }",
        r#"{"a":1,"a":2} x"#,
        r#"{"a":1.5} {}"#,
        "[1.5,]",
        "[01.5]",
        "[1e]",
        "[-]",
        r#"{"a":-0,"a":"\ud800"}"#,
    ] {
        assert!(!json::is_well_formed(text.as_bytes()), "{text}");
        assert!(
            parse(text).is_err(),
            "{text} is not accepted by the strict parser either"
        );
    }
    assert!(!json::is_well_formed(b""));
    assert!(!json::is_well_formed(b"\xff"));
    assert!(!json::is_well_formed(b"\xef\xbb\xbf{}"));
    assert!(!json::is_well_formed(b"\"\xc3\x28\""));
}

#[test]
fn a_value_the_strict_parser_accepts_is_well_formed_and_a_syntax_error_is_not() {
    for vector in ["C-001", "C-002", "C-005"] {
        let payload = self::vector(&format!("{vector}/input/payload.json"));
        assert!(json::parse(&payload).is_ok(), "{vector}");
        assert!(json::is_well_formed(&payload), "{vector}");
    }
    for vector in ["C-003", "C-004"] {
        let payload = self::vector(&format!("{vector}/input/payload.json"));
        assert!(json::parse(&payload).is_err(), "{vector}");
        assert!(
            json::is_well_formed(&payload),
            "{vector} breaks a rule of the profile, not the syntax"
        );
    }
}

const TOKENS: [&str; 30] = [
    "{",
    "}",
    "[",
    "]",
    ",",
    ":",
    " ",
    "\n",
    "\"a\"",
    "\"b\"",
    "\"\\u0061\"",
    "\"\\ud83d\\ude00\"",
    "\"\\ud83d\"",
    "\"\\x\"",
    "\"",
    "1",
    "0",
    "01",
    "-",
    "-0",
    "1.5",
    "1e5",
    "1e",
    "9007199254740993",
    "null",
    "true",
    "fals",
    "\u{e9}",
    "\u{feff}",
    "\t",
];

proptest! {
    #[test]
    fn well_formedness_agrees_with_an_independent_json_parser(
        tokens in proptest::collection::vec(proptest::sample::select(TOKENS.to_vec()), 0..30),
    ) {
        let text: String = tokens.concat();
        let independent = serde_json::from_slice::<serde_json::Value>(text.as_bytes()).is_ok();
        prop_assert_eq!(json::is_well_formed(text.as_bytes()), independent, "{}", text);
        if json::parse(text.as_bytes()).is_ok() {
            prop_assert!(json::is_well_formed(text.as_bytes()));
        }
        if json::parse(text.as_bytes()) == Err(FormatError::Json) {
            prop_assert!(!json::is_well_formed(text.as_bytes()));
        }
    }
}
