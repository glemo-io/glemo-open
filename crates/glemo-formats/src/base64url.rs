//! Base64url without padding (RFC 7515 section 2).

use crate::FormatError;
use alloc::vec::Vec;
use base64ct::{Base64UrlUnpadded, Encoding};

/// Decodes `input` as unpadded base64url.
///
/// Only the canonical encoding of a byte string is accepted: the URL-safe alphabet, no padding, no whitespace and
/// zero bits after the last symbol.
///
/// # Errors
///
/// Returns [`FormatError::Base64`] for any other text.
pub fn decode(input: &str) -> Result<Vec<u8>, FormatError> {
    Base64UrlUnpadded::decode_vec(input).map_err(|_| FormatError::Base64)
}
