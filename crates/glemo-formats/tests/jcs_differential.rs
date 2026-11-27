//! The in-house canonicalizer agrees byte for byte with two independent RFC 8785 implementations.

extern crate alloc;

use alloc::collections::BTreeMap;
use alloc::string::String;
use glemo_formats::jcs;
use glemo_formats::json::{self, Value};
use proptest::prelude::*;

const MAX_SAFE: i64 = 9_007_199_254_740_991;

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
        integer().prop_map(Value::Int),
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
        Value::Int(n) => serde_json::Value::Number((*n).into()),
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

    #[test]
    fn parsing_never_panics_and_canonical_form_is_a_fixed_point(bytes in proptest::collection::vec(any::<u8>(), 0..64)) {
        if let Ok(value) = json::parse(&bytes) {
            let canonical = jcs::to_vec(&value);
            prop_assert_eq!(jcs::parse_canonical(&canonical), Ok(value));
            let reparsed = json::parse(&canonical).expect("canonical output parses");
            prop_assert_eq!(jcs::to_vec(&reparsed), canonical);
        }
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
        map.insert((*key).into(), Value::Int(i64::try_from(i).expect("small")));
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
