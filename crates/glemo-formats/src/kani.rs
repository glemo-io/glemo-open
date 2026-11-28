//! Bounded proofs for `cargo kani` of the decoders of fixed-size values: the base64url text of a key identifier.
//!
//! They show that the decoder does not panic, and agrees with the encoder, for every text of that exact length. They say
//! nothing about inputs of another length, which the fuzz targets and the property tests cover.

use crate::base64url;

/// Characters in the unpadded base64url text of 32 bytes, the thumbprint that a `kid` holds (RFC 7638).
const KID_CHARACTERS: usize = 43;
const THUMBPRINT_BYTES: usize = 32;

/// Every text of 43 characters is rejected or decodes to 32 bytes that encode back to the same text, so a `kid` has
/// one spelling.
#[kani::proof]
#[kani::unwind(48)]
fn a_kid_text_decodes_to_one_thumbprint_or_is_rejected() {
    let text: [u8; KID_CHARACTERS] = kani::any();
    let Ok(text) = core::str::from_utf8(&text) else {
        return;
    };
    if let Ok(decoded) = base64url::decode(text) {
        assert_eq!(decoded.len(), THUMBPRINT_BYTES);
        assert_eq!(base64url::encode(&decoded), text);
    }
}

/// Every thumbprint encodes to 43 characters of the base64url alphabet that decode back to it.
#[kani::proof]
#[kani::unwind(48)]
fn a_thumbprint_encodes_to_a_kid_text_that_decodes_back() {
    let thumbprint: [u8; THUMBPRINT_BYTES] = kani::any();
    let text = base64url::encode(&thumbprint);
    assert_eq!(text.len(), KID_CHARACTERS);
    assert!(
        text.bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-' || byte == b'_')
    );
    assert_eq!(
        base64url::decode(&text).as_deref(),
        Ok(thumbprint.as_slice())
    );
}
