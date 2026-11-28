//! The check that the `x` of an Ed25519 JWK is a point encoding (RFC 8032 section 5.1.3) of a point of large order, against
//! an independent oracle.

mod common;

use common::{data_json, hex};
use glemo_verify_core::sig::is_ed25519_point;

fn encoding(text: &str) -> [u8; 32] {
    hex(text).try_into().expect("32 bytes")
}

#[test]
fn the_decoding_agrees_with_the_oracle_on_every_string() {
    let cases = data_json("ed25519/points.json");
    let cases = cases.as_array().expect("an array");
    assert_eq!(cases.len(), 1232);
    let mut valid = 0;
    for case in cases {
        let name = case["name"].as_str().expect("a name");
        let expected = case["valid"].as_bool().expect("a verdict");
        let x = encoding(case["x"].as_str().expect("hexadecimal"));
        assert_eq!(is_ed25519_point(&x), expected, "{name}: {}", case["x"]);
        valid += usize::from(expected);
    }
    assert_eq!(valid, 620);
}

#[test]
fn public_keys_derived_from_seeds_decode() {
    for key in [
        "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a",
        "3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c",
        "ea4a6c63e29c520abef5507b132ec5f9954776aebebe7b92421eea691446d22c",
        "1398f62c6d1a457c51ba6a4b5f3dbd2f69fca93216218dc8997e416bd17d93ca",
    ] {
        assert!(is_ed25519_point(&encoding(key)), "{key}");
    }
}

#[test]
fn the_cases_of_the_decoding_rule_are_decided_as_section_5_1_3_says() {
    let one = |last: u8, first: u8| {
        let mut x = [0u8; 32];
        x[0] = first;
        x[31] = last;
        x
    };
    assert!(
        !is_ed25519_point(&one(0, 1)),
        "y = 1, the identity, has order 1"
    );
    assert!(!is_ed25519_point(&one(0x80, 1)), "x = 0 with the sign bit");
    assert!(!is_ed25519_point(&one(0, 2)), "y = 2 has no x");
    let mut y_equal_p = [0xff; 32];
    y_equal_p[0] = 0xed;
    y_equal_p[31] = 0x7f;
    assert!(!is_ed25519_point(&y_equal_p), "y = p is not canonical");
    assert!(!is_ed25519_point(&[0xff; 32]), "y above p");
}

#[test]
fn the_eight_points_of_small_order_are_rejected() {
    let cases = data_json("ed25519/points.json");
    let small: Vec<&serde_json::Value> = cases
        .as_array()
        .expect("an array")
        .iter()
        .filter(|case| {
            case["name"]
                .as_str()
                .is_some_and(|name| name.starts_with("small order"))
        })
        .collect();
    assert_eq!(small.len(), 8);
    for case in small {
        let x = encoding(case["x"].as_str().expect("hexadecimal"));
        assert!(!is_ed25519_point(&x), "{}", case["name"]);
    }
}
