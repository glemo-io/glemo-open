//! Base64url without padding (RFC 7515 section 2): only the canonical encoding of a byte string is accepted.

extern crate alloc;

use alloc::string::{String, ToString};
use alloc::vec::Vec;
use base64ct::{Base64UrlUnpadded, Encoding};
use glemo_formats::{FormatError, base64url};
use proptest::prelude::*;

#[test]
fn decodes_rfc_4648_vectors_without_padding() {
    for (encoded, decoded) in [
        ("", &b""[..]),
        ("Zg", b"f"),
        ("Zm8", b"fo"),
        ("Zm9v", b"foo"),
        ("Zm9vYg", b"foob"),
        ("Zm9vYmE", b"fooba"),
        ("Zm9vYmFy", b"foobar"),
    ] {
        assert_eq!(
            base64url::decode(encoded).as_deref(),
            Ok(decoded),
            "{encoded:?}"
        );
    }
}

#[test]
fn encodes_without_padding_in_the_url_safe_alphabet() {
    assert_eq!(base64url::encode(b""), "");
    assert_eq!(base64url::encode(b"f"), "Zg");
    assert_eq!(base64url::encode(b"fo"), "Zm8");
    assert_eq!(base64url::encode(&[0xfb, 0xff, 0xfe]), "-__-");
    assert_eq!(base64url::decode("-__-"), Ok(Vec::from([0xfb, 0xff, 0xfe])));
}

#[test]
fn decodes_the_url_safe_alphabet() {
    assert_eq!(base64url::decode("-_8"), Ok(Vec::from([0xfb, 0xff])));
    assert_eq!(base64url::decode("-_-_"), Ok(Vec::from([0xfb, 0xff, 0xbf])));
}

#[test]
fn decodes_the_rfc_7515_a1_protected_header() {
    let decoded = base64url::decode("eyJ0eXAiOiJKV1QiLA0KICJhbGciOiJIUzI1NiJ9").expect("valid");
    assert_eq!(decoded, b"{\"typ\":\"JWT\",\r\n \"alg\":\"HS256\"}");
}

#[test]
fn rejects_padded_or_noncanonical_base64url() {
    for encoded in [
        "Zg==",
        "Zm8=",
        "Zm9v=",
        "=",
        "==",
        "Zg=",
        "Zh",
        "Zi",
        "Zm9",
        "Zm9vYh",
        "Z",
        "Zm9vY",
        "Zm9vYmFyY",
        "+/8",
        "Zm+v",
        "Zm/v",
        " Zm9v",
        "Zm9v ",
        "Zm9v\n",
        "Zm 9v",
        "Zm9v\0",
        "Zm9\u{e9}",
        "Zm9v\u{1f600}",
        "Zm9v%3D",
    ] {
        assert_eq!(
            base64url::decode(encoded),
            Err(FormatError::Base64),
            "{encoded:?}"
        );
    }
}

#[test]
fn rejects_every_noncanonical_final_symbol() {
    let alphabet: Vec<char> = ('A'..='Z')
        .chain('a'..='z')
        .chain('0'..='9')
        .chain(['-', '_'])
        .collect();
    for (index, symbol) in alphabet.iter().enumerate() {
        let one_byte = String::from("Z") + &symbol.to_string();
        assert_eq!(
            base64url::decode(&one_byte).is_ok(),
            index & 0b1111 == 0,
            "{one_byte}"
        );
        let two_bytes = String::from("Zm") + &symbol.to_string();
        assert_eq!(
            base64url::decode(&two_bytes).is_ok(),
            index & 0b11 == 0,
            "{two_bytes}"
        );
    }
}

proptest! {
    #[test]
    fn round_trips_every_byte_string(bytes in proptest::collection::vec(any::<u8>(), 0..200)) {
        let encoded = Base64UrlUnpadded::encode_string(&bytes);
        prop_assert_eq!(base64url::decode(&encoded), Ok(bytes));
    }

    #[test]
    fn accepts_only_what_re_encodes_to_the_same_text(text in "[A-Za-z0-9_=+/ -]{0,40}") {
        if let Ok(bytes) = base64url::decode(&text) {
            prop_assert_eq!(Base64UrlUnpadded::encode_string(&bytes), text);
        }
    }
}
