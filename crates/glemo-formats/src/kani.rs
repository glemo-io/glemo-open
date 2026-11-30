//! Bounded proofs for `cargo kani` of the decoding of the base64url text of a key identifier.
//!
//! A `kid` is the unpadded base64url of a 32-byte thumbprint (RFC 7638): 43 characters, which are ten groups of four
//! characters for 3 bytes each and a tail of three characters for the last 2 bytes. A proof over the whole text does
//! not finish in ten minutes, so the harnesses prove the two shapes of group, with the fixed-size interface of
//! `base64ct` that `base64url::decode` and `base64url::encode` wrap. That the ten groups are handled by the same loop
//! is not proved here: the tests, the differential tests and the fuzz targets cover the text as a whole.
//!
//! Two harnesses cover the Key Binding JWT parser. One runs `KbJwt::parse` over every text of three characters, each a
//! dot or `A`, which reaches the size, parts and empty-part checks and nothing past them. The other proves that a time
//! claim is read from every integer of the profile's range and is rejected exactly when it is negative. The decoding
//! of the parts, the JSON and the other claims have no bounded proof: `parse` over two to eight arbitrary bytes or over
//! five characters from that alphabet, and the split of the text into its parts over six arbitrary bytes or five
//! characters from that alphabet, each ran for 8 to 25 minutes without a result, because of the string searches of the
//! standard library. The tests, the mutation tests and the `kb_jwt` fuzz target cover them.
//!
//! One harness covers the reading of an entry of a status list: for a list of two bytes, every width of 0 to 255 bits
//! and every index of 64 bits, `read_entry` never panics and returns the entry that the bit-by-bit definition of draft
//! section 4.1 gives, or `None` exactly when the width is not 1, 2, 4 or 8 or the entry is not inside the list. The
//! inflating of the list and the claims have no bounded proof; the tests, the mutation tests and the `status_list`
//! fuzz target cover them.
//!
//! Proof times are those of Kani 0.68 with CBMC 6.11, four harnesses at a time on a 16-core x86-64 machine.

use crate::json::{Integer, Value};
use crate::kb_jwt::{self, KbJwt};
use crate::status_list::read_entry;
use base64ct::{Base64UrlUnpadded, Encoding};

/// Every group of four bytes is rejected, or decodes to 3 bytes that encode back to the same four bytes, so a group
/// has one spelling, and decoding never panics. Unwind 6: the four characters. Proof time: 102 s.
#[kani::proof]
#[kani::unwind(6)]
fn a_group_of_four_characters_decodes_to_one_spelling_or_is_rejected() {
    let text: [u8; 4] = kani::any();
    let mut bytes = [0_u8; 3];
    if let Ok(decoded) = Base64UrlUnpadded::decode(text, &mut bytes) {
        assert_eq!(decoded.len(), 3);
        let mut again = [0_u8; 4];
        let encoded = Base64UrlUnpadded::encode(decoded, &mut again);
        assert_eq!(encoded.map(str::as_bytes), Ok(text.as_slice()));
    }
}

/// Every tail of three bytes is rejected, or decodes to 2 bytes that encode back to the same three bytes: the bits
/// after the last character must be zero. Unwind 6. Proof time: 44 s.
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

/// Every 3 bytes encode to four characters that decode back to them. Unwind 6. Proof time: 50 s.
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

/// Every 2 bytes encode to a tail of three characters that decodes back to them. Unwind 6. Proof time: 30 s.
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

/// Parsing a Key Binding JWT of three characters, each a dot or `A`, never panics. Unwind 4. Proof time: 54 s.
#[kani::proof]
#[kani::unwind(4)]
fn kb_jwt_parse_never_panics() {
    let dots: [bool; 3] = kani::any();
    let bytes = dots.map(|dot| if dot { b'.' } else { b'A' });
    if let Ok(text) = core::str::from_utf8(&bytes) {
        let _ = KbJwt::parse(text);
    }
}

/// A time claim is read from every integer of the profile's range, and is `None` exactly for a negative one. Unwind 2. Proof time: 1 s.
#[kani::proof]
#[kani::unwind(2)]
fn kb_jwt_time_is_a_non_negative_integer() {
    let number: i64 = kani::any();
    if let Ok(integer) = Integer::new(number) {
        let time = kb_jwt::time(Some(Value::Int(integer)));
        assert_eq!(time.is_some(), number >= 0);
        if let Some(time) = time {
            assert_eq!(i64::try_from(time), Ok(number));
        }
    }
}

/// `read_entry` over a list of two bytes returns, for every width and every index, the entry that the bit definition of
/// draft section 4.1 gives (the least significant bit of each byte is the first), and `None` for a width that is not 1,
/// 2, 4 or 8 and for an entry that is not inside the list. Unwind 10.
#[kani::proof]
#[kani::unwind(10)]
fn a_status_list_entry_is_the_bits_the_draft_defines_or_none() {
    let list: [u8; 2] = kani::any();
    let bits: u8 = kani::any();
    let idx: u64 = kani::any();
    let read = read_entry(&list, bits, idx);
    let start = u128::from(idx) * u128::from(bits);
    if matches!(bits, 1 | 2 | 4 | 8) && start + u128::from(bits) <= 16 {
        let mut expected = 0_u8;
        for offset in 0..bits {
            let position = start + u128::from(offset);
            let byte = list[usize::try_from(position >> 3).unwrap_or(usize::MAX)];
            let bit = (byte >> u32::try_from(position & 7).unwrap_or(0)) & 1;
            expected |= bit << offset;
        }
        assert_eq!(read, Some(expected));
    } else {
        assert_eq!(read, None);
    }
}
