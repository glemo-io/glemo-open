//! The in-house canonicalizer agrees byte for byte with two independent RFC 8785 implementations.

extern crate alloc;

use alloc::collections::BTreeMap;
use alloc::string::{String, ToString};
use alloc::vec::Vec;
use glemo_formats::FormatError;
use glemo_formats::jcs;
use glemo_formats::json::{self, Integer, Value};
use proptest::prelude::*;
use proptest::sample::Index;
use serde::Deserialize;
use serde::de::{self, DeserializeSeed, Deserializer, MapAccess, SeqAccess, Visitor};
use std::fs;

const MAX_SAFE: i64 = 9_007_199_254_740_991;
const MAX_NESTING: usize = 32;

fn int(n: i64) -> Value {
    Value::Int(Integer::new(n).expect("within the safe range"))
}

fn character() -> impl Strategy<Value = char> {
    prop_oneof![
        4 => proptest::char::range(' ', '~'),
        2 => proptest::char::range('\0', '\u{1f}'),
        1 => Just('"'),
        1 => Just('\\'),
        1 => Just('\u{7f}'),
        2 => proptest::char::range('\u{80}', '\u{7ff}'),
        2 => proptest::char::range('\u{800}', '\u{d7ff}'),
        3 => proptest::char::range('\u{e000}', '\u{ffff}'),
        3 => proptest::char::range('\u{10000}', '\u{10ffff}'),
        1 => Just('\u{2028}'),
        1 => Just('\u{2029}'),
    ]
}

fn text() -> impl Strategy<Value = String> {
    proptest::collection::vec(character(), 0..8).prop_map(|chars| chars.into_iter().collect())
}

fn integer() -> impl Strategy<Value = i64> {
    prop_oneof![
        3 => -MAX_SAFE..=MAX_SAFE,
        1 => -1000_i64..=1000,
        1 => Just(MAX_SAFE),
        1 => Just(-MAX_SAFE),
    ]
}

fn value() -> impl Strategy<Value = Value> {
    let leaf = prop_oneof![
        Just(Value::Null),
        any::<bool>().prop_map(Value::Bool),
        integer().prop_map(int),
        text().prop_map(Value::String),
    ];
    leaf.prop_recursive(4, 48, 6, |inner| {
        prop_oneof![
            proptest::collection::vec(inner.clone(), 0..6).prop_map(Value::Array),
            proptest::collection::btree_map(text(), inner, 0..6).prop_map(Value::Object),
        ]
    })
}

fn to_serde(value: &Value) -> serde_json::Value {
    match value {
        Value::Null => serde_json::Value::Null,
        Value::Bool(b) => serde_json::Value::Bool(*b),
        Value::Int(n) => serde_json::Value::Number(n.get().into()),
        Value::String(s) => serde_json::Value::String(s.clone()),
        Value::Array(items) => serde_json::Value::Array(items.iter().map(to_serde).collect()),
        Value::Object(map) => serde_json::Value::Object(
            map.iter()
                .map(|(k, v)| (k.clone(), to_serde(v)))
                .collect::<serde_json::Map<String, serde_json::Value>>(),
        ),
    }
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(2048))]

    #[test]
    fn agrees_with_two_reference_crates(value in value()) {
        let ours = jcs::to_vec(&value);
        let reference = to_serde(&value);
        let canonicalizer = serde_json_canonicalizer::to_vec(&reference).expect("serializes");
        let serde_jcs = serde_jcs::to_vec(&reference).expect("serializes");
        prop_assert_eq!(&ours, &canonicalizer);
        prop_assert_eq!(&ours, &serde_jcs);
    }

    #[test]
    fn canonical_output_reparses_to_the_same_value(value in value()) {
        let bytes = jcs::to_vec(&value);
        prop_assert_eq!(jcs::parse_canonical(&bytes), Ok(value.clone()));
        prop_assert_eq!(json::parse(&bytes), Ok(value));
    }

    #[test]
    fn reference_output_is_accepted_as_canonical(value in value()) {
        let reference = to_serde(&value);
        let bytes = serde_json_canonicalizer::to_vec(&reference).expect("serializes");
        prop_assert_eq!(jcs::parse_canonical(&bytes), Ok(value));
    }
}

#[test]
fn object_keys_sort_the_same_for_every_implementation_on_surrogate_boundaries() {
    let keys = [
        "\u{ffff}",
        "\u{10000}",
        "\u{e000}",
        "\u{d7ff}",
        "\u{1f600}",
        "\u{fb33}",
        "a",
        "\u{0}",
    ];
    let mut map = BTreeMap::new();
    for (i, key) in keys.iter().enumerate() {
        map.insert((*key).into(), int(i64::try_from(i).expect("small")));
    }
    let value = Value::Object(map);
    let ours = jcs::to_vec(&value);
    let reference = to_serde(&value);
    assert_eq!(
        ours,
        serde_json_canonicalizer::to_vec(&reference).expect("serializes")
    );
    assert_eq!(ours, serde_jcs::to_vec(&reference).expect("serializes"));
}

#[test]
fn frozen_vectors_agree_with_both_reference_crates() {
    for name in ["C-001", "C-002"] {
        let dir = format!("{}/../../vectors/TV-C/{name}", env!("CARGO_MANIFEST_DIR"));
        let input = fs::read(format!("{dir}/input/payload.json")).expect("the input exists");
        let expected =
            fs::read(format!("{dir}/expected/canonical.json")).expect("the expectation exists");
        let reference: serde_json::Value =
            serde_json::from_slice(&input).expect("the reference parses it");
        assert_eq!(
            serde_json_canonicalizer::to_vec(&reference).expect("serializes"),
            expected,
            "{name}: serde_json_canonicalizer"
        );
        assert_eq!(
            serde_jcs::to_vec(&reference).expect("serializes"),
            expected,
            "{name}: serde_jcs"
        );
    }
}

const SPLICES: &[&str] = &[
    " ",
    "\n",
    "\t",
    "\u{feff}",
    "\"",
    "\\",
    "\\u00e9",
    "\\ud800",
    "\\udc00",
    "\\ud83d\\ude00",
    "\\u0000",
    "\\x",
    "\\/",
    ",",
    ":",
    "{",
    "}",
    "[",
    "]",
    ",\"a\":1",
    "\"a\":1,\"a\":2,",
    "{\"k\":1,\"k\":2}",
    "-0",
    "-",
    "+1",
    "01",
    "1.5",
    "1e2",
    "1E+400",
    "0.0",
    "9007199254740992",
    "-9007199254740992",
    "9223372036854775808",
    "18446744073709551616",
    "NaN",
    "null",
    "true",
    "tru",
    "\u{0}",
    "\u{7f}",
    "\u{2028}",
    "\u{ffff}",
    "\u{1f600}",
];

#[derive(Clone, Debug)]
enum Edit {
    Insert(usize),
    Delete,
    Replace(u8),
    Truncate,
    Duplicate,
}

fn edit() -> impl Strategy<Value = (Index, Edit)> {
    let kind = prop_oneof![
        4 => (0..SPLICES.len()).prop_map(Edit::Insert),
        2 => Just(Edit::Delete),
        2 => any::<u8>().prop_map(Edit::Replace),
        1 => Just(Edit::Truncate),
        1 => Just(Edit::Duplicate),
    ];
    (any::<Index>(), kind)
}

fn apply(bytes: &mut Vec<u8>, (index, edit): (Index, Edit)) {
    let at = index.index(bytes.len() + 1);
    match edit {
        Edit::Insert(which) => {
            let tail = bytes.split_off(at);
            bytes.extend_from_slice(SPLICES[which].as_bytes());
            bytes.extend_from_slice(&tail);
        }
        Edit::Delete if at < bytes.len() => {
            bytes.remove(at);
        }
        Edit::Replace(byte) if at < bytes.len() => bytes[at] = byte,
        Edit::Truncate => bytes.truncate(at),
        Edit::Duplicate => {
            let end = (at + 8).min(bytes.len());
            let piece = bytes[at.min(end)..end].to_vec();
            let tail = bytes.split_off(end);
            bytes.extend_from_slice(&piece);
            bytes.extend_from_slice(&tail);
        }
        _ => {}
    }
}

fn mutated_canonical_json() -> impl Strategy<Value = Vec<u8>> {
    (value(), proptest::collection::vec(edit(), 0..4)).prop_map(|(value, edits)| {
        let mut bytes = jcs::to_vec(&value);
        for edit in edits {
            apply(&mut bytes, edit);
        }
        bytes
    })
}

fn nested_json() -> impl Strategy<Value = Vec<u8>> {
    let opener = prop_oneof![
        Just("["),
        Just("{\"a\":"),
        Just("[{\"b\":"),
        Just("{\"c\":[")
    ];
    let closer = |open: &str| match open {
        "[" => "]",
        "{\"a\":" => "}",
        "[{\"b\":" => "}]",
        _ => "]}",
    };
    (
        opener,
        0_usize..400,
        prop_oneof![Just("1"), Just("null"), Just("\"x\""), Just("")],
    )
        .prop_map(move |(open, depth, leaf)| {
            let mut text = open.repeat(depth);
            text.push_str(leaf);
            text.push_str(&closer(open).repeat(depth));
            text.into_bytes()
        })
}

fn long_string_json() -> impl Strategy<Value = Vec<u8>> {
    let piece = prop_oneof![
        6 => "[ -!#-\\[\\]-~]{1,40}",
        2 => Just("\\n".to_owned()),
        2 => Just("\\u00e9".to_owned()),
        1 => Just("\\ud83d\\ude00".to_owned()),
        1 => Just("\\ud83d".to_owned()),
        1 => Just("\\q".to_owned()),
        1 => Just("\u{e9}\u{1f600}".to_owned()),
        1 => Just("\u{1}".to_owned()),
        1 => Just("\\\"".to_owned()),
    ];
    (
        proptest::collection::vec(piece, 0..300),
        any::<bool>(),
        any::<bool>(),
    )
        .prop_map(|(pieces, as_key, close)| {
            let body: String = pieces.concat();
            let mut text = if as_key {
                format!("{{\"{body}\":1")
            } else {
                format!("[\"{body}\"")
            };
            if close {
                text.push(if as_key { '}' } else { ']' });
            }
            text.into_bytes()
        })
}

fn number_json() -> impl Strategy<Value = Vec<u8>> {
    (
        "-?[0-9]{1,30}(\\.[0-9]{1,12})?([eE][+-]?[0-9]{1,4})?",
        0..3_u8,
    )
        .prop_map(|(number, shape)| {
            match shape {
                0 => number,
                1 => format!("[{number},{number}]"),
                _ => format!("{{\"n\":{number}}}"),
            }
            .into_bytes()
        })
}

fn duplicate_key_json() -> impl Strategy<Value = Vec<u8>> {
    (
        proptest::collection::btree_map(text(), value(), 1..5),
        any::<Index>(),
        value(),
        any::<bool>(),
    )
        .prop_map(|(members, which, other, wrap)| {
            let key = members
                .keys()
                .nth(which.index(members.len()))
                .expect("in range")
                .clone();
            let canonical = jcs::to_vec(&Value::Object(members));
            let mut bytes = Vec::from(*b"{");
            bytes.extend_from_slice(&jcs::to_vec(&Value::String(key)));
            bytes.push(b':');
            bytes.extend_from_slice(&jcs::to_vec(&other));
            bytes.push(b',');
            bytes.extend_from_slice(&canonical[1..]);
            if wrap {
                bytes.insert(0, b'[');
                bytes.push(b']');
            }
            bytes
        })
}

fn near_valid_json() -> impl Strategy<Value = Vec<u8>> {
    prop_oneof![
        2 => duplicate_key_json(),
        4 => mutated_canonical_json(),
        2 => nested_json(),
        2 => long_string_json(),
        2 => number_json(),
        1 => proptest::collection::vec(any::<u8>(), 0..64),
    ]
}

const NUMBER_TOKEN: &str = "$serde_json::private::Number";

struct Reference {
    value: Value,
    strict: bool,
}

impl Reference {
    fn accepted(value: Value) -> Self {
        Self {
            value,
            strict: true,
        }
    }

    fn rejected() -> Self {
        Self {
            value: Value::Null,
            strict: false,
        }
    }

    fn number(lexeme: &str) -> Self {
        let plain = !lexeme.contains(['.', 'e', 'E']);
        let negative_zero =
            lexeme.starts_with('-') && lexeme.trim_start_matches('-').chars().all(|c| c == '0');
        match lexeme.parse::<i128>() {
            Ok(n)
                if plain
                    && !negative_zero
                    && n.unsigned_abs() <= u128::from(MAX_SAFE.unsigned_abs()) =>
            {
                Self::accepted(int(i64::try_from(n).expect("within the safe range")))
            }
            _ => Self::rejected(),
        }
    }
}

impl<'de> Deserialize<'de> for Reference {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        Enclosing(0).deserialize(deserializer)
    }
}

struct Enclosing(usize);

impl<'de> DeserializeSeed<'de> for Enclosing {
    type Value = Reference;

    fn deserialize<D: Deserializer<'de>>(self, deserializer: D) -> Result<Reference, D::Error> {
        deserializer.deserialize_any(ReferenceVisitor { enclosing: self.0 })
    }
}

struct ReferenceVisitor {
    enclosing: usize,
}

impl ReferenceVisitor {
    fn open<E: de::Error>(&self) -> Result<Enclosing, E> {
        if self.enclosing < MAX_NESTING {
            Ok(Enclosing(self.enclosing + 1))
        } else {
            Err(E::custom("more than 32 nested containers"))
        }
    }
}

impl<'de> Visitor<'de> for ReferenceVisitor {
    type Value = Reference;

    fn expecting(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("a JSON value")
    }

    fn visit_unit<E: de::Error>(self) -> Result<Reference, E> {
        Ok(Reference::accepted(Value::Null))
    }

    fn visit_bool<E: de::Error>(self, v: bool) -> Result<Reference, E> {
        Ok(Reference::accepted(Value::Bool(v)))
    }

    fn visit_i64<E: de::Error>(self, v: i64) -> Result<Reference, E> {
        Ok(Reference::number(&v.to_string()))
    }

    fn visit_u64<E: de::Error>(self, v: u64) -> Result<Reference, E> {
        Ok(Reference::number(&v.to_string()))
    }

    fn visit_f64<E: de::Error>(self, _: f64) -> Result<Reference, E> {
        Ok(Reference::rejected())
    }

    fn visit_str<E: de::Error>(self, v: &str) -> Result<Reference, E> {
        Ok(Reference::accepted(Value::String(v.into())))
    }

    fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Reference, A::Error> {
        let inner = self.open()?;
        let mut items = Vec::new();
        let mut strict = true;
        while let Some(item) = seq.next_element_seed(Enclosing(inner.0))? {
            strict &= item.strict;
            items.push(item.value);
        }
        Ok(Reference {
            value: Value::Array(items),
            strict,
        })
    }

    fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Reference, A::Error> {
        let mut members = BTreeMap::new();
        let mut strict = true;
        let mut first = true;
        while let Some(key) = map.next_key::<String>()? {
            if first && key == NUMBER_TOKEN {
                let lexeme: String = map.next_value()?;
                return Ok(Reference::number(&lexeme));
            }
            let inner = self.open()?;
            first = false;
            let member: Reference = map.next_value_seed(inner)?;
            strict &= member.strict;
            if members.insert(key, member.value).is_some() {
                strict = false;
            }
        }
        if first {
            self.open::<A::Error>()?;
        }
        Ok(Reference {
            value: Value::Object(members),
            strict,
        })
    }
}

fn check_parser_contract(bytes: &[u8]) -> Result<(), TestCaseError> {
    let ours = json::parse(bytes);
    match (&ours, serde_json::from_slice::<Reference>(bytes)) {
        (Ok(value), Ok(reference)) => {
            prop_assert!(
                reference.strict,
                "accepted a document that breaks a strictness rule"
            );
            prop_assert_eq!(value, &reference.value);
            let canonical = jcs::to_vec(value);
            prop_assert_eq!(jcs::parse_canonical(&canonical), Ok(value.clone()));
            prop_assert_eq!(
                serde_json_canonicalizer::to_vec(&to_serde(value)).expect("serializes"),
                canonical
            );
        }
        (Ok(_), Err(error)) => prop_assert!(false, "accepted what the reference rejects: {error}"),
        (Err(error), Ok(reference)) => {
            prop_assert!(
                !reference.strict,
                "rejected a strict document with {:?}",
                error
            );
            prop_assert!(
                *error != FormatError::Json,
                "a syntactically valid document must not be reported as malformed"
            );
        }
        (Err(_), Err(_)) => {}
    }
    Ok(())
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(4096))]

    #[test]
    fn near_valid_json_never_panics_and_stays_consistent(bytes in near_valid_json()) {
        check_parser_contract(&bytes)?;
    }
}

#[test]
fn deep_nesting_is_rejected_past_the_depth_limit_and_accepted_below_it() {
    let nested = |depth: usize| format!("{}1{}", "[".repeat(depth), "]".repeat(depth));
    assert!(json::parse(nested(MAX_NESTING).as_bytes()).is_ok());
    assert_eq!(
        json::parse(nested(MAX_NESTING + 1).as_bytes()),
        Err(FormatError::Json)
    );
    assert!(serde_json::from_slice::<Reference>(nested(MAX_NESTING).as_bytes()).is_ok());
    assert!(serde_json::from_slice::<Reference>(nested(MAX_NESTING + 1).as_bytes()).is_err());
}

#[test]
fn the_reference_runs_with_arbitrary_precision_and_float_roundtrip() {
    let kept: serde_json::Value = serde_json::from_str("1.50").expect("valid");
    assert_eq!(serde_json::to_string(&kept).expect("serializes"), "1.50");
}

#[test]
fn the_result_does_not_depend_on_serde_json_features() {
    assert_eq!(json::parse(b"1.5"), Err(FormatError::NotInteger));
    assert_eq!(json::parse(b"1.50"), Err(FormatError::NotInteger));
    assert_eq!(json::parse(b"-0"), Err(FormatError::NotInteger));
    assert_eq!(json::parse(b"1e2"), Err(FormatError::NotInteger));
    assert_eq!(json::parse(b"[0.1]"), Err(FormatError::NotInteger));
    assert_eq!(
        json::parse(b"123456789012345678901234567890"),
        Err(FormatError::IntegerRange)
    );
    assert_eq!(jcs::parse_canonical(b"1.5"), Err(FormatError::NotInteger));
    assert_eq!(
        json::parse(b"9007199254740992"),
        Err(FormatError::IntegerRange)
    );
    assert_eq!(
        json::parse(br#"{"$serde_json::private::Number":"1.5"}"#),
        Ok(Value::Object(BTreeMap::from([(
            "$serde_json::private::Number".to_string(),
            Value::String("1.5".to_string())
        )])))
    );
}
