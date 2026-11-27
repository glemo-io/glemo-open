use core::fmt;

/// Why a byte string or text was rejected.
///
/// Every variant is a rejection by a strict parser; none is recoverable by retrying with the same input.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum FormatError {
    /// The text is not the canonical unpadded base64url encoding of a byte string.
    Base64,
    /// The bytes are not well-formed JSON text: syntax, UTF-8, surrogates or nesting depth.
    Json,
    /// An object holds two members whose names are equal after unescaping.
    DuplicateKey,
    /// A number is not a plain integer: it has a fraction, an exponent, is negative zero or exceeds 64 bits.
    NotInteger,
    /// An integer has an absolute value of 2^53 or more.
    IntegerRange,
    /// The bytes are valid JSON but differ from the RFC 8785 serialization of the value they parse to.
    NotCanonical,
}

impl fmt::Display for FormatError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Base64 => "not canonical unpadded base64url",
            Self::Json => "malformed JSON",
            Self::DuplicateKey => "duplicate object key",
            Self::NotInteger => "number is not an integer",
            Self::IntegerRange => "integer outside the range -(2^53 - 1) to 2^53 - 1",
            Self::NotCanonical => "JSON is not in RFC 8785 canonical form",
        })
    }
}

impl core::error::Error for FormatError {}
