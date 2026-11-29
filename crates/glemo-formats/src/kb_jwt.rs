//! The Key Binding JWT of RFC 9901 section 4.3, read as the receipt profile requires.
//!
//! A Key Binding JWT is a JWS Compact Serialization (RFC 7515 section 7.1) signed by the holder. [`KbJwt::parse`]
//! checks its form and the claims RFC 9901 requires; it verifies no signature and compares no claim to an expected
//! value, which the verifier does with the key of the receipt.

use crate::FormatError;
use crate::base64url;
use crate::json::{self, Value};
use alloc::collections::BTreeMap;
use alloc::string::String;
use alloc::vec::Vec;

/// The largest Key Binding JWT a verifier reads, 16 KiB.
pub const MAX_KB_JWT_BYTES: usize = 16 * 1024;

const TYP: &str = "kb+jwt";
const ALG: &str = "ES256";
const SIGNATURE_BYTES: usize = 64;
const FORBIDDEN: [&str; 4] = ["b64", "x5c", "x5u", "jku"];

type Members = BTreeMap<String, Value>;

/// Why a Key Binding JWT was rejected. Every reason is reported as `E_KB_JWT`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum KbJwtReason {
    /// The text is longer than [`MAX_KB_JWT_BYTES`].
    TooLarge,
    /// The text does not have exactly three parts separated by dots.
    Parts,
    /// One of the three parts is empty.
    EmptyPart,
    /// A part is not the canonical unpadded base64url encoding of a byte string.
    Encoding,
    /// The header or the payload is not well-formed JSON text: syntax, UTF-8, surrogates or nesting depth.
    Json,
    /// The header or the payload holds two object members whose names are equal after unescaping.
    DuplicateKey,
    /// The header or the payload holds a number that is not an integer below 2^53.
    Number,
    /// The header or the payload is JSON but not an object.
    NotObject,
    /// The header has no `typ`, or it is not exactly `kb+jwt`.
    Typ,
    /// The header has no `alg`, or it is not exactly `ES256`.
    Alg,
    /// The header carries `crit`.
    Crit,
    /// The header carries `b64`, `x5c`, `x5u` or `jku`.
    HeaderForbidden,
    /// The header carries a `jwk` that is not a JSON object.
    HeaderJwk,
    /// The signature is not the 64 bytes of an ES256 signature.
    Signature,
    /// The payload has no `iat`, or it is not an integer from 0 to 2^53 - 1.
    Iat,
    /// The payload has no `aud`, or it is not one string.
    Aud,
    /// The payload has no `nonce`, or it is not a string.
    Nonce,
    /// The payload has no `sd_hash`, or it is not the unpadded base64url of 32 bytes.
    SdHash,
    /// The payload has an `exp` that is not an integer from 0 to 2^53 - 1.
    Exp,
    /// The payload has an `nbf` that is not an integer from 0 to 2^53 - 1.
    Nbf,
}

impl KbJwtReason {
    pub(crate) const fn message(self) -> &'static str {
        match self {
            Self::TooLarge => "key binding JWT is larger than 16 KiB",
            Self::Parts => "key binding JWT does not have exactly three parts",
            Self::EmptyPart => "key binding JWT has an empty part",
            Self::Encoding => "key binding JWT part is not canonical unpadded base64url",
            Self::Json => "key binding JWT header or payload is not well-formed JSON",
            Self::DuplicateKey => "key binding JWT header or payload repeats a member name",
            Self::Number => {
                "key binding JWT header or payload has a number that is not an integer below 2^53"
            }
            Self::NotObject => "key binding JWT header or payload is not a JSON object",
            Self::Typ => "key binding JWT header typ is missing or is not kb+jwt",
            Self::Alg => "key binding JWT header alg is missing or is not ES256",
            Self::Crit => "key binding JWT header carries crit",
            Self::HeaderForbidden => "key binding JWT header carries b64, x5c, x5u or jku",
            Self::HeaderJwk => "key binding JWT header jwk is not an object",
            Self::Signature => "key binding JWT signature is not 64 bytes",
            Self::Iat => "key binding JWT claim iat is missing or is not a non-negative integer",
            Self::Aud => "key binding JWT claim aud is missing or is not a string",
            Self::Nonce => "key binding JWT claim nonce is missing or is not a string",
            Self::SdHash => {
                "key binding JWT claim sd_hash is missing or is not the base64url of 32 bytes"
            }
            Self::Exp => "key binding JWT claim exp is not a non-negative integer",
            Self::Nbf => "key binding JWT claim nbf is not a non-negative integer",
        }
    }
}

/// A Key Binding JWT whose form is sound: three canonical base64url parts, a header with `typ` `kb+jwt` and `alg`
/// `ES256`, and a payload with `iat`, `aud`, `nonce` and `sd_hash`. Nothing is verified against a key or an expected
/// value.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct KbJwt {
    signing_input: String,
    signature: Vec<u8>,
    header_jwk: Option<Members>,
    /// The time the token was issued, in seconds since the Unix epoch.
    pub iat: u64,
    /// The single intended receiver.
    pub aud: String,
    /// The value that ties the token to one transaction.
    pub nonce: String,
    /// The SHA-256 digest the token claims over the presentation, decoded.
    pub sd_hash: [u8; 32],
    /// The time the token expires, if the payload has one.
    pub exp: Option<u64>,
    /// The time before which the token is not valid, if the payload has one.
    pub nbf: Option<u64>,
}

impl KbJwt {
    /// Parses `text` as a Key Binding JWT.
    ///
    /// The text must be at most [`MAX_KB_JWT_BYTES`] long and have exactly three non-empty parts separated by dots,
    /// each canonical unpadded base64url with no whitespace around or inside it. The header and the payload are JSON
    /// objects under the strict rules of [`json::parse`]: unique member names, integers below 2^53 and at most 32
    /// nested containers. A number that is not an integer below 2^53 is rejected wherever it is, a fractional `iat`
    /// included, because the profile's JSON allows no other.
    ///
    /// The header must have `typ` equal to `kb+jwt` and `alg` equal to `ES256`, and must not carry `crit` (a
    /// critical parameter is one this implementation could not understand), `b64` (the signing input is always the
    /// two base64url parts), `x5c`, `x5u` or `jku`. A `jwk` must be an object and is returned unchecked. Other
    /// members are ignored. The payload must have an integer `iat`, a string `aud`, a string `nonce` and an
    /// `sd_hash` that is the base64url of 32 bytes; `exp` and `nbf` are read when present. Times are integers from 0
    /// to 2^53 - 1. The signature must be 64 bytes, as ES256 requires (RFC 7518 section 3.4).
    ///
    /// # Errors
    ///
    /// [`FormatError::KbJwt`] with the first violation, in the order the rules are listed above: size, parts,
    /// empty part, base64url, signature length, JSON, then the header rules in the order `typ`, `alg`, `crit`,
    /// `b64`/`x5c`/`x5u`/`jku`, `jwk`, then the payload rules in the order `iat`, `aud`, `nonce`, `sd_hash`, `exp`,
    /// `nbf`. All of them are reported as `E_KB_JWT`.
    pub fn parse(text: &str) -> Result<Self, FormatError> {
        if text.len() > MAX_KB_JWT_BYTES {
            return reject(KbJwtReason::TooLarge);
        }
        let (signing_input, header, payload, signature) = parts(text)?;
        let header = decode(header)?;
        let payload = decode(payload)?;
        let signature = decode(signature)?;
        if signature.len() != SIGNATURE_BYTES {
            return reject(KbJwtReason::Signature);
        }
        let mut header = object(&header)?;
        let mut payload = object(&payload)?;
        check_header(&header)?;
        let header_jwk = match header.remove("jwk") {
            None => None,
            Some(Value::Object(key)) => Some(key),
            Some(_) => return reject(KbJwtReason::HeaderJwk),
        };
        let iat = required_time(payload.remove("iat"), KbJwtReason::Iat)?;
        let aud = string(payload.remove("aud"), KbJwtReason::Aud)?;
        let nonce = string(payload.remove("nonce"), KbJwtReason::Nonce)?;
        let sd_hash = digest(payload.remove("sd_hash"))?;
        let exp = optional_time(payload.remove("exp"), KbJwtReason::Exp)?;
        let nbf = optional_time(payload.remove("nbf"), KbJwtReason::Nbf)?;
        Ok(Self {
            signing_input: String::from(signing_input),
            signature,
            header_jwk,
            iat,
            aud,
            nonce,
            sd_hash,
            exp,
            nbf,
        })
    }

    /// The JWS signing input: the header text, a dot and the payload text, as received.
    #[must_use]
    pub fn signing_input(&self) -> &[u8] {
        self.signing_input.as_bytes()
    }

    /// The 64 signature bytes, `r` followed by `s`.
    #[must_use]
    pub fn signature(&self) -> &[u8] {
        &self.signature
    }

    /// The `jwk` member of the header, if there is one: a JSON object whose contents are not checked.
    #[must_use]
    pub fn header_jwk(&self) -> Option<&BTreeMap<String, Value>> {
        self.header_jwk.as_ref()
    }
}

fn parts(text: &str) -> Result<(&str, &str, &str, &str), FormatError> {
    let Some((signing_input, signature)) = text.rsplit_once('.') else {
        return reject(KbJwtReason::Parts);
    };
    let Some((header, payload)) = signing_input.split_once('.') else {
        return reject(KbJwtReason::Parts);
    };
    if payload.contains('.') {
        return reject(KbJwtReason::Parts);
    }
    if header.is_empty() || payload.is_empty() || signature.is_empty() {
        return reject(KbJwtReason::EmptyPart);
    }
    Ok((signing_input, header, payload, signature))
}

fn reject<T>(reason: KbJwtReason) -> Result<T, FormatError> {
    Err(FormatError::KbJwt(reason))
}

fn decode(part: &str) -> Result<Vec<u8>, FormatError> {
    base64url::decode(part).or_else(|_| reject(KbJwtReason::Encoding))
}

fn object(bytes: &[u8]) -> Result<Members, FormatError> {
    match json::parse(bytes) {
        Ok(Value::Object(members)) => Ok(members),
        Ok(_) => reject(KbJwtReason::NotObject),
        Err(FormatError::DuplicateKey) => reject(KbJwtReason::DuplicateKey),
        Err(FormatError::NotInteger | FormatError::IntegerRange) => reject(KbJwtReason::Number),
        Err(_) => reject(KbJwtReason::Json),
    }
}

fn check_header(header: &Members) -> Result<(), FormatError> {
    if !matches!(header.get("typ"), Some(Value::String(typ)) if typ == TYP) {
        return reject(KbJwtReason::Typ);
    }
    if !matches!(header.get("alg"), Some(Value::String(alg)) if alg == ALG) {
        return reject(KbJwtReason::Alg);
    }
    if header.contains_key("crit") {
        return reject(KbJwtReason::Crit);
    }
    if FORBIDDEN.iter().any(|name| header.contains_key(*name)) {
        return reject(KbJwtReason::HeaderForbidden);
    }
    Ok(())
}

fn string(value: Option<Value>, reason: KbJwtReason) -> Result<String, FormatError> {
    match value {
        Some(Value::String(text)) => Ok(text),
        _ => reject(reason),
    }
}

pub(crate) fn time(value: Option<Value>) -> Option<u64> {
    match value {
        Some(Value::Int(number)) => u64::try_from(number.get()).ok(),
        _ => None,
    }
}

fn required_time(value: Option<Value>, reason: KbJwtReason) -> Result<u64, FormatError> {
    time(value).map_or_else(|| reject(reason), Ok)
}

fn optional_time(value: Option<Value>, reason: KbJwtReason) -> Result<Option<u64>, FormatError> {
    match value {
        None => Ok(None),
        some => required_time(some, reason).map(Some),
    }
}

fn digest(value: Option<Value>) -> Result<[u8; 32], FormatError> {
    let text = string(value, KbJwtReason::SdHash)?;
    match base64url::decode(&text).map(<[u8; 32]>::try_from) {
        Ok(Ok(bytes)) => Ok(bytes),
        _ => reject(KbJwtReason::SdHash),
    }
}
