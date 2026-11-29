//! Bounded proofs for `cargo kani` of the decoding of the base64url text of a key identifier.
//!
//! A `kid` is the unpadded base64url of a 32-byte thumbprint (RFC 7638): 43 characters, which are ten groups of four
//! characters for 3 bytes each and a tail of three characters for the last 2 bytes. A proof over the whole text does
//! not finish in ten minutes, so the harnesses prove the two shapes of group, with the fixed-size interface of
//! `base64ct` that `base64url::decode` and `base64url::encode` wrap. That the ten groups are handled by the same loop
//! is not proved here: the tests, the differential tests and the fuzz targets cover the text as a whole.
//!
//! The last harness runs the Key Binding JWT parser over every text of three characters, each a dot or `A`. That
//! reaches the size, parts and empty-part checks and nothing past them: with the base64url and JSON code in the path,
//! texts of two to eight arbitrary bytes and of five characters from that alphabet each ran for 10 to 25 minutes
//! without a result. The decoding of the parts and of the JSON is covered by the tests, the mutation tests and the
//! `kb_jwt` fuzz target.
//!
//! Proof times are those of Kani 0.68 with CBMC 6.11, four harnesses at a time on a 16-core x86-64 machine.

use crate::kb_jwt::KbJwt;
use base64ct::{Base64UrlUnpadded, Encoding};

/// Every group of four bytes is rejected, or decodes to 3 bytes that encode back to the same four bytes, so a group
/// has one spelling, and decoding never panics. Unwind 6: the four characters. Proof time: 124 s.
#[kani::proof]
#[kani::unwind(6)]
fn a_group_of_four_characters_decodes_to_one_spelling_or_is_rejected() {
    let text: [u8; 2] = kani::any();
    let mut bytes = [0_u8; 3];
    if let Ok(decoded) = Base64UrlUnpadded::decode(text, &mut bytes) {
        assert_eq!(decoded.len(), 3);
        let mut again = [0_u8; 4];
        let encoded = Base64UrlUnpadded::encode(decoded, &mut again);
        assert_eq!(encoded.map(str::as_bytes), Ok(text.as_slice()));
    }
}

/// Every tail of three bytes is rejected, or decodes to 2 bytes that encode back to the same three bytes: the bits
/// after the last character must be zero. Unwind 6. Proof time: 52 s.
#[kani::proof]
#[kani::unwind(6)]
fn a_tail_of_three_characters_decodes_to_one_spelling_or_is_rejected() {
    let text: [u8; 3] = kani::any();
    let mut bytes = [0_u8; 2];
    if let Ok(decoded) = Base64UrlUnpadded::decode(text, &mut bytes) {
        assert_eq!(decoded.len(), 2);
        let mut again = [0_u8; 3];
        let encoded = Base64UrlUnpadded::encode(decoded, &mut again);
        assert_eq!(encoded.map(str::as_bytes), Ok(text.as_slice()));
    }
}

/// Every 3 bytes encode to four characters that decode back to them. Unwind 6. Proof time: 59 s.
#[kani::proof]
#[kani::unwind(6)]
fn three_bytes_encode_to_a_group_that_decodes_back() {
    let bytes: [u8; 3] = kani::any();
    let mut text = [0_u8; 4];
    let Ok(encoded) = Base64UrlUnpadded::encode(&bytes, &mut text) else {
        panic!("four characters hold three bytes");
    };
    let mut decoded = [0_u8; 3];
    assert_eq!(
        Base64UrlUnpadded::decode(encoded, &mut decoded),
        Ok(bytes.as_slice())
    );
}

/// Every 2 bytes encode to a tail of three characters that decodes back to them. Unwind 6. Proof time: 35 s.
#[kani::proof]
#[kani::unwind(6)]
fn two_bytes_encode_to_a_tail_that_decodes_back() {
    let bytes: [u8; 2] = kani::any();
    let mut text = [0_u8; 3];
    let Ok(encoded) = Base64UrlUnpadded::encode(&bytes, &mut text) else {
        panic!("three characters hold two bytes");
    };
    let mut decoded = [0_u8; 2];
    assert_eq!(
        Base64UrlUnpadded::decode(encoded, &mut decoded),
        Ok(bytes.as_slice())
    );
}

/// Parsing a Key Binding JWT of three characters, each a dot or `A`, never panics. Unwind 4. Proof time: 59 s.
#[kani::proof]
#[kani::unwind(4)]
fn kb_jwt_parse_never_panics() {
    let dots: [bool; 3] = kani::any();
    let bytes = dots.map(|dot| if dot { b'.' } else { b'A' });
    if let Ok(text) = core::str::from_utf8(&bytes) {
        let _ = KbJwt::parse(text);
    }
}
