//! The Status List Token of draft-ietf-oauth-status-list-21, read as the receipt profile requires (profile section
//! 5.5).
//!
//! [`StatusListToken::parse`] reads the two forms a status list is served in and applies every rule that needs no key:
//! the form, the header and the claims, the lifetime and that `lst` is canonical base64url. It keeps the list
//! compressed: [`StatusListToken::inflate`] reads it, once the signatures have been verified. `parse` verifies no
//! signature and compares no claim to a receipt or a clock, which the verification core does with the keys of the
//! trust bundle.
//!
//! The standard defines the compact JWT. The profile adds a JWS JSON General form with two signatures, `ES256` and
//! then `ML-DSA-65`, whose payload is canonical and carries a `sig_policy` that names them, and limits the life of a
//! token to 24 hours, the size of a token to 1 MiB and the size of the decompressed list to 1 MiB.

use crate::claims::Digest;
use crate::header::Alg;
use crate::json::{self, Value};
use crate::{FormatError, base64url, jcs, kb_jwt};
use alloc::boxed::Box;
use alloc::collections::{BTreeMap, BTreeSet};
use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;
use miniz_oxide::inflate::TINFLStatus;
use miniz_oxide::inflate::core::{DecompressorOxide, decompress, inflate_flags};

/// The only `typ` a status list token may carry.
pub const TYP: &str = "statuslist+jwt";

/// The largest token a verifier reads, 1 MiB.
///
/// The draft gives no limit. A list of 2^22 entries of 2 bits, the most the limit on the decompressed list allows,
/// compresses to far less than this.
pub const MAX_TOKEN_BYTES: usize = 1024 * 1024;

/// The largest decompressed list a verifier accepts, 1 MiB: 4,194,304 entries of 2 bits.
///
/// The draft gives no limit. Appendix C of the draft holds lists of up to this size.
pub const MAX_LIST_BYTES: usize = 1024 * 1024;

/// The longest life of a token, 24 hours in seconds: the draft recommends an `exp` and the profile fixes this limit.
pub const MAX_LIFETIME: u64 = 86_400;

const BITS: u8 = 2;
const ES256_SIGNATURE_BYTES: usize = 64;
const ML_DSA_65_SIGNATURE_BYTES: usize = 3309;
const FORBIDDEN: [&str; 5] = ["x5c", "x5u", "jku", "jwk", "b64"];
const SIGNERS: [Alg; 2] = [Alg::Es256, Alg::MlDsa65];

type Members = BTreeMap<String, Value>;

/// Why a status list token was rejected. Every reason is reported as `E_STATUS_TOKEN`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum StatusTokenReason {
    /// The input is longer than [`MAX_TOKEN_BYTES`].
    TooLarge,
    /// A compact token does not have exactly three parts separated by dots.
    Parts,
    /// A part of a compact token, a member of a General token that holds base64url, or a signature is not the
    /// canonical unpadded base64url encoding of a byte string.
    Encoding,
    /// A JSON text is not well-formed: syntax, UTF-8, surrogates or nesting depth.
    Json,
    /// A JSON object holds two members whose names are equal after unescaping.
    DuplicateKey,
    /// A JSON number is not an integer below 2^53.
    Number,
    /// A header or a payload is JSON but not an object.
    NotObject,
    /// A General token is not a JWS JSON General Serialization object, or a signature entry is not one.
    Structure,
    /// A General token does not have exactly two signatures.
    SignatureCount,
    /// A signature has the algorithm of the other position: the first must be `ES256` and the second `ML-DSA-65`.
    SignatureOrder,
    /// The payload of a General token is not the RFC 8785 canonical form of the claims it holds.
    NotCanonical,
    /// A header has no `typ`, or it is not exactly `statuslist+jwt`.
    Typ,
    /// A header has no `alg`, or it is not the one the position requires.
    Alg,
    /// A header has no `kid`, or it is not the unpadded base64url of a 32-byte thumbprint.
    Kid,
    /// A header, protected or not, carries `x5c`, `x5u`, `jku`, `jwk` or `b64`.
    HeaderForbidden,
    /// An unprotected header repeats a name of the protected header of its signature.
    HeaderRepeated,
    /// A header carries `crit`.
    Crit,
    /// A signature does not have the length its algorithm gives.
    Signature,
    /// The payload of a General token has no `sig_policy` that names the two signers in order.
    SigPolicy,
    /// A compact token whose payload has a `sig_policy`: it declares a policy of several signatures that one `ES256`
    /// signature cannot meet, which is what a General token re-written as a compact token looks like.
    CompactPolicy,
    /// The payload has no `sub`, or it is not a non-empty string.
    Sub,
    /// The payload has no `iat`, or it is not an integer from 0 to 2^53 - 1.
    Iat,
    /// The payload has no `exp`, or it is not an integer from 0 to 2^53 - 1.
    Exp,
    /// `exp` is not after `iat`, or is more than [`MAX_LIFETIME`] seconds after it.
    Lifetime,
    /// The payload has a `ttl` that is not a positive integer.
    Ttl,
    /// The payload has no `status_list`, or it is not an object.
    StatusList,
    /// `status_list.bits` is missing or is not 2.
    Bits,
    /// `status_list.lst` is missing or is not a string.
    Lst,
    /// `lst` is not the canonical unpadded base64url encoding of a byte string.
    ListEncoding,
    /// The list has no entries, or `lst` is empty.
    ListEmpty,
    /// `lst` does not start with a zlib header: it is not zlib, which a DEFLATE stream without the wrapper is.
    ListNotZlib,
    /// The zlib header asks for a preset dictionary.
    ListDictionary,
    /// The DEFLATE data is corrupt or ends early.
    ListCorrupt,
    /// The Adler-32 checksum of the zlib stream is not that of the data.
    ListChecksum,
    /// Bytes follow the end of the zlib stream.
    ListTrailing,
    /// The list is longer than [`MAX_LIST_BYTES`] once decompressed.
    ListTooLarge,
}

impl StatusTokenReason {
    pub(crate) const fn message(self) -> &'static str {
        match self {
            Self::TooLarge => "status list token is larger than 1 MiB",
            Self::Parts => "status list token does not have exactly three parts",
            Self::Encoding => "status list token has text that is not canonical unpadded base64url",
            Self::Json => "status list token header or payload is not well-formed JSON",
            Self::DuplicateKey => "status list token repeats a member name",
            Self::Number => "status list token has a number that is not an integer below 2^53",
            Self::NotObject => "status list token header or payload is not a JSON object",
            Self::Structure => "status list token is not a JWS JSON General Serialization object",
            Self::SignatureCount => "status list token does not have exactly two signatures",
            Self::SignatureOrder => {
                "status list token signature has the algorithm of the other position: the order is ES256, then ML-DSA-65"
            }
            Self::NotCanonical => "status list token payload is not in RFC 8785 canonical form",
            Self::Typ => "status list token header typ is missing or is not statuslist+jwt",
            Self::Alg => {
                "status list token header alg is missing or is not the one its position requires"
            }
            Self::Kid => {
                "status list token header kid is missing or is not the base64url of a 32-byte thumbprint"
            }
            Self::HeaderForbidden => "status list token header carries x5c, x5u, jku, jwk or b64",
            Self::HeaderRepeated => {
                "status list token unprotected header repeats a name of the protected header"
            }
            Self::Crit => "status list token header carries crit",
            Self::Signature => {
                "status list token signature does not have the length of its algorithm"
            }
            Self::SigPolicy => {
                "status list token payload has no sig_policy naming the ES256 and ML-DSA-65 signers in order"
            }
            Self::CompactPolicy => {
                "status list token declares a signature policy that the compact form cannot meet"
            }
            Self::Sub => "status list token claim sub is missing or is not a non-empty string",
            Self::Iat => "status list token claim iat is missing or is not a non-negative integer",
            Self::Exp => "status list token claim exp is missing or is not a non-negative integer",
            Self::Lifetime => {
                "status list token exp is not after iat or is more than 24 hours after it"
            }
            Self::Ttl => "status list token claim ttl is not a positive integer",
            Self::StatusList => {
                "status list token claim status_list is missing or is not an object"
            }
            Self::Bits => "status list token status_list.bits is missing or is not 2",
            Self::Lst => "status list token status_list.lst is missing or is not a string",
            Self::ListEncoding => "status list token lst is not canonical unpadded base64url",
            Self::ListEmpty => "status list token list has no entries",
            Self::ListNotZlib => "status list token lst is not a zlib stream",
            Self::ListDictionary => "status list token lst asks for a zlib preset dictionary",
            Self::ListCorrupt => "status list token lst holds corrupt or truncated DEFLATE data",
            Self::ListChecksum => "status list token lst has a wrong Adler-32 checksum",
            Self::ListTrailing => {
                "status list token lst has bytes after the end of the zlib stream"
            }
            Self::ListTooLarge => "status list token list is larger than 1 MiB once decompressed",
        }
    }
}

/// The serialization a status list token was read from.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum TokenForm {
    /// The compact JWT of the standard, signed with `ES256` only.
    Compact,
    /// The JWS JSON General Serialization of the profile, signed with `ES256` and `ML-DSA-65`.
    General,
}

/// One signature of a status list token, with what a verifier needs to check it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StatusSignature {
    alg: Alg,
    kid: String,
    signing_input: Vec<u8>,
    signature: Vec<u8>,
}

impl StatusSignature {
    /// The `alg` of the protected header, taken from the header and never from a key.
    #[must_use]
    pub const fn alg(&self) -> Alg {
        self.alg
    }

    /// The `kid` of the protected header: the unpadded base64url of a 32-byte thumbprint.
    #[must_use]
    pub fn kid(&self) -> &str {
        &self.kid
    }

    /// The JWS signing input: the protected header text, a dot and the payload text, exactly as received.
    #[must_use]
    pub fn signing_input(&self) -> &[u8] {
        &self.signing_input
    }

    /// The decoded signature bytes: 64 for `ES256`, 3309 for `ML-DSA-65`.
    #[must_use]
    pub fn signature(&self) -> &[u8] {
        &self.signature
    }
}

/// A status list token whose form is sound: a header and a payload that meet every rule of the profile and a list that
/// is still compressed. No signature is verified, nothing is compared to a receipt or a clock and the list is not
/// inflated: [`StatusListToken::inflate`] does that, for the caller that has verified the signatures.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StatusListToken {
    form: TokenForm,
    signatures: Vec<StatusSignature>,
    sub: String,
    iat: u64,
    exp: u64,
    ttl: Option<u64>,
    compressed: Vec<u8>,
}

impl StatusListToken {
    /// Parses `bytes` as a status list token.
    ///
    /// The input is refused if it is longer than [`MAX_TOKEN_BYTES`]. ASCII whitespace around the whole input is
    /// ignored, and the first byte after it tells the form: `{` is the JWS JSON General Serialization of the profile
    /// and anything else is the compact JWT of the standard. Whitespace inside a compact token is not base64url and
    /// is refused.
    ///
    /// A compact token has exactly three canonical unpadded base64url parts and an `ES256` signature of 64 bytes, and
    /// its payload has no `sig_policy`: a payload that declares one asks for signatures a compact token cannot have,
    /// as when the first signature of a General token is written as a compact token. A
    /// General token has exactly two signatures, `ES256` and then `ML-DSA-65` of 3309 bytes, and its payload must be
    /// canonical (RFC 8785) and hold a `sig_policy` whose `signers` name those two as `alg` and `kid`, in that order.
    /// Members of `sig_policy` other than `signers` are ignored. Like
    /// the receipt envelope, a General token ignores members it does not define at the top level and in a signature
    /// entry, refuses a flattened `protected`, `header` or `signature` at the top level, and applies the rules of the
    /// protected header to an unprotected `header` too, which may not repeat a protected name.
    ///
    /// Every header must have `typ` equal to `statuslist+jwt` and a `kid` that is the unpadded base64url of 32
    /// bytes, and no `x5c`, `x5u`, `jku`, `jwk`, `b64` or `crit`; other members are ignored. A header and a payload
    /// are JSON objects under the strict rules of [`json::parse`].
    ///
    /// The payload must have a non-empty string `sub`, integers `iat` and `exp` from 0 to 2^53 - 1 with `exp` after
    /// `iat` by at most [`MAX_LIFETIME`] seconds, a `status_list` object with `bits` equal to 2 and a string `lst`,
    /// and when present a positive integer `ttl`. Every other member, `aggregation_uri` among them, is ignored.
    ///
    /// `lst` must be canonical unpadded base64url. What it holds is kept as it is and is not read: the zlib stream
    /// (RFC 1950) with no preset dictionary, whose DEFLATE data (RFC 1951) inflates to at most [`MAX_LIST_BYTES`], with
    /// a correct Adler-32 checksum, ending exactly where the text ends and holding at least one byte, is checked by
    /// [`StatusListToken::inflate`]. The draft verifies the signature before it decompresses (section 8.3), and
    /// inflating costs time that an unsigned token must not be able to ask for.
    ///
    /// # Errors
    ///
    /// [`FormatError::StatusToken`] with the first violation, in this order: the size, whitespace included; for a
    /// compact token the parts, the base64url of the three parts, the signature length, the header (`typ`, `alg`,
    /// `kid`, the forbidden members, `crit`) and the payload; for a General token the JSON of the object, its
    /// structure, the number of signatures, the base64url of the payload, the structure and base64url of each
    /// signature entry, then for each signature in order its protected header, its unprotected header and its length,
    /// then the payload (canonical form, JSON) and its `sig_policy`. The claims are read in the order `sub`, `iat`,
    /// `exp`, the lifetime, `ttl`, `status_list`, `bits` and `lst`, and a compact token has its `sig_policy` refused
    /// after its header and before its claims. All of them are reported as `E_STATUS_TOKEN`.
    pub fn parse(bytes: &[u8]) -> Result<Self, FormatError> {
        if bytes.len() > MAX_TOKEN_BYTES {
            return reject(StatusTokenReason::TooLarge);
        }
        let bytes = bytes.trim_ascii();
        if bytes.first() == Some(&b'{') {
            general(bytes)
        } else {
            compact(bytes)
        }
    }

    /// The serialization the token was read from.
    #[must_use]
    pub const fn form(&self) -> TokenForm {
        self.form
    }

    /// The signatures in the order they appeared: one for a compact token, two for a General token.
    #[must_use]
    pub fn signatures(&self) -> &[StatusSignature] {
        &self.signatures
    }

    /// The URI of the list, which a verifier compares to the URI a receipt names.
    #[must_use]
    pub fn sub(&self) -> &str {
        &self.sub
    }

    /// The time the list was issued, in seconds since the Unix epoch: the date the list is evidence for.
    #[must_use]
    pub const fn iat(&self) -> u64 {
        self.iat
    }

    /// The time the token expires, in seconds since the Unix epoch, after `iat` and at most 24 hours after it.
    #[must_use]
    pub const fn exp(&self) -> u64 {
        self.exp
    }

    /// The number of seconds a cached copy is fresh for, if the token says.
    #[must_use]
    pub const fn ttl(&self) -> Option<u64> {
        self.ttl
    }

    /// Inflates the list.
    ///
    /// Call it only after the signatures of the token have verified. The list is the zlib stream (RFC 1950) with no
    /// preset dictionary whose DEFLATE data (RFC 1951) inflates to at most [`MAX_LIST_BYTES`], with a correct Adler-32
    /// checksum, ending exactly where `lst` ends and holding at least one byte. The inflated bytes are read as entries
    /// of 2 bits, least significant bits first (draft section 4.1).
    ///
    /// # Errors
    ///
    /// [`FormatError::StatusToken`] with the reason the list is refused: [`StatusTokenReason::ListEmpty`],
    /// [`ListNotZlib`](StatusTokenReason::ListNotZlib), [`ListDictionary`](StatusTokenReason::ListDictionary),
    /// [`ListCorrupt`](StatusTokenReason::ListCorrupt), [`ListChecksum`](StatusTokenReason::ListChecksum),
    /// [`ListTrailing`](StatusTokenReason::ListTrailing) or [`ListTooLarge`](StatusTokenReason::ListTooLarge), all of
    /// them `E_STATUS_TOKEN`.
    pub fn inflate(&self) -> Result<StatusList, FormatError> {
        inflate(&self.compressed).map(|bytes| StatusList { bytes })
    }
}

/// The inflated list of a status list token: entries of 2 bits.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StatusList {
    bytes: Vec<u8>,
}

impl StatusList {
    /// The inflated bytes: the bytes that [`StatusList::get`] reads entries from.
    #[must_use]
    pub fn bytes(&self) -> &[u8] {
        &self.bytes
    }

    /// The number of entries in the list.
    #[must_use]
    pub fn entries(&self) -> u64 {
        u64::try_from(self.bytes.len()).map_or(u64::MAX, |bytes| bytes << 2)
    }

    /// The value of entry `idx`, from 0 to 3, or `None` if the list has no such entry.
    ///
    /// A verifier must reject a receipt whose index is beyond the list (draft section 8.3).
    #[must_use]
    pub fn get(&self, idx: u64) -> Option<u8> {
        read_entry(&self.bytes, BITS, idx)
    }
}

/// Reads entry `idx` of `list`, in which every entry has `bits` bits.
///
/// Entry `idx` is in byte `idx * bits / 8`, shifted right by `idx * bits mod 8` and masked to `bits` bits: the entries
/// are packed from the least significant bit of each byte (draft section 4.1). Returns `None` if `bits` is not 1, 2, 4
/// or 8, or the list has no such entry.
#[must_use]
pub fn read_entry(list: &[u8], bits: u8, idx: u64) -> Option<u8> {
    if !matches!(bits, 1 | 2 | 4 | 8) {
        return None;
    }
    let bit = idx.checked_mul(u64::from(bits))?;
    let byte = list.get(usize::try_from(bit >> 3).ok()?)?;
    let shift = u32::try_from(bit & 7).ok()?;
    Some((byte >> shift) & (u8::MAX >> (8 - bits)))
}

fn reject<T>(reason: StatusTokenReason) -> Result<T, FormatError> {
    Err(FormatError::StatusToken(reason))
}

fn decode(text: &str) -> Result<Vec<u8>, FormatError> {
    base64url::decode(text).or_else(|_| reject(StatusTokenReason::Encoding))
}

fn json_reason(error: FormatError) -> StatusTokenReason {
    match error {
        FormatError::DuplicateKey => StatusTokenReason::DuplicateKey,
        FormatError::NotInteger | FormatError::IntegerRange => StatusTokenReason::Number,
        FormatError::NotCanonical => StatusTokenReason::NotCanonical,
        _ => StatusTokenReason::Json,
    }
}

fn members(value: Result<Value, FormatError>) -> Result<Members, FormatError> {
    match value {
        Ok(Value::Object(members)) => Ok(members),
        Ok(_) => reject(StatusTokenReason::NotObject),
        Err(error) => reject(json_reason(error)),
    }
}

fn compact(bytes: &[u8]) -> Result<StatusListToken, FormatError> {
    let Ok(text) = core::str::from_utf8(bytes) else {
        return reject(StatusTokenReason::Encoding);
    };
    let mut parts = text.split('.');
    let (Some(header), Some(payload), Some(signature), None) =
        (parts.next(), parts.next(), parts.next(), parts.next())
    else {
        return reject(StatusTokenReason::Parts);
    };
    let signing_input = [header.as_bytes(), b".", payload.as_bytes()].concat();
    let (header, payload, signature) = (decode(header)?, decode(payload)?, decode(signature)?);
    if signature.len() != ES256_SIGNATURE_BYTES {
        return reject(StatusTokenReason::Signature);
    }
    let header = members(json::parse(&header))?;
    let kid = check_header(&header, Alg::Es256, None)?;
    let claims = members(json::parse(&payload))?;
    if claims.contains_key("sig_policy") {
        return reject(StatusTokenReason::CompactPolicy);
    }
    let claims = Claims::read(claims)?;
    Ok(claims.into_token(
        TokenForm::Compact,
        vec![StatusSignature {
            alg: Alg::Es256,
            kid,
            signing_input,
            signature,
        }],
    ))
}

fn general(bytes: &[u8]) -> Result<StatusListToken, FormatError> {
    let mut object = members(json::parse(bytes))?;
    if ["protected", "header", "signature"]
        .iter()
        .any(|name| object.contains_key(*name))
    {
        return reject(StatusTokenReason::Structure);
    }
    let Some(Value::String(payload_b64)) = object.remove("payload") else {
        return reject(StatusTokenReason::Structure);
    };
    let Some(Value::Array(entries)) = object.remove("signatures") else {
        return reject(StatusTokenReason::Structure);
    };
    if entries.len() != SIGNERS.len() {
        return reject(StatusTokenReason::SignatureCount);
    }
    let payload = decode(&payload_b64)?;
    let mut pending = Vec::with_capacity(entries.len());
    for entry in entries {
        let Value::Object(mut entry) = entry else {
            return reject(StatusTokenReason::Structure);
        };
        let (Some(Value::String(protected_b64)), Some(Value::String(signature))) =
            (entry.remove("protected"), entry.remove("signature"))
        else {
            return reject(StatusTokenReason::Structure);
        };
        let unprotected = match entry.remove("header") {
            None => None,
            Some(Value::Object(header)) => Some(header),
            Some(_) => return reject(StatusTokenReason::Structure),
        };
        let protected = decode(&protected_b64)?;
        pending.push((protected_b64, protected, decode(&signature)?, unprotected));
    }
    let mut signatures = Vec::with_capacity(pending.len());
    for (index, (protected_b64, protected, signature, unprotected)) in
        pending.into_iter().enumerate()
    {
        let (alg, swapped) = if index == 0 {
            (SIGNERS[0], SIGNERS[1])
        } else {
            (SIGNERS[1], SIGNERS[0])
        };
        let header = members(json::parse(&protected))?;
        let names: BTreeSet<&String> = header.keys().collect();
        let kid = check_header(&header, alg, Some(swapped))?;
        if let Some(unprotected) = &unprotected {
            check_unprotected(unprotected, &names)?;
        }
        if signature.len() != signature_bytes(alg) {
            return reject(StatusTokenReason::Signature);
        }
        let mut signing_input = Vec::with_capacity(protected_b64.len() + 1 + payload_b64.len());
        signing_input.extend_from_slice(protected_b64.as_bytes());
        signing_input.push(b'.');
        signing_input.extend_from_slice(payload_b64.as_bytes());
        signatures.push(StatusSignature {
            alg,
            kid,
            signing_input,
            signature,
        });
    }
    let mut claims = members(jcs::parse_canonical(&payload))?;
    if !names_the_signers(claims.remove("sig_policy"), &signatures) {
        return reject(StatusTokenReason::SigPolicy);
    }
    Ok(Claims::read(claims)?.into_token(TokenForm::General, signatures))
}

const fn signature_bytes(alg: Alg) -> usize {
    match alg {
        Alg::MlDsa65 => ML_DSA_65_SIGNATURE_BYTES,
        _ => ES256_SIGNATURE_BYTES,
    }
}

fn check_header(header: &Members, alg: Alg, swapped: Option<Alg>) -> Result<String, FormatError> {
    if !matches!(header.get("typ"), Some(Value::String(typ)) if typ == TYP) {
        return reject(StatusTokenReason::Typ);
    }
    match header.get("alg") {
        Some(Value::String(name)) if name == alg.as_str() => {}
        Some(Value::String(name)) if swapped.is_some_and(|other| name == other.as_str()) => {
            return reject(StatusTokenReason::SignatureOrder);
        }
        _ => return reject(StatusTokenReason::Alg),
    }
    let kid = match header.get("kid") {
        Some(Value::String(kid)) if Digest::from_base64url(kid).is_ok() => kid.clone(),
        _ => return reject(StatusTokenReason::Kid),
    };
    check_members(header)?;
    Ok(kid)
}

fn check_unprotected(header: &Members, protected: &BTreeSet<&String>) -> Result<(), FormatError> {
    check_members(header)?;
    if header.keys().any(|name| protected.contains(name)) {
        return reject(StatusTokenReason::HeaderRepeated);
    }
    Ok(())
}

fn check_members(header: &Members) -> Result<(), FormatError> {
    if FORBIDDEN.iter().any(|name| header.contains_key(*name)) {
        return reject(StatusTokenReason::HeaderForbidden);
    }
    if header.contains_key("crit") {
        return reject(StatusTokenReason::Crit);
    }
    Ok(())
}

fn names_the_signers(policy: Option<Value>, signatures: &[StatusSignature]) -> bool {
    let Some(Value::Object(policy)) = policy else {
        return false;
    };
    let Some(Value::Array(signers)) = policy.get("signers") else {
        return false;
    };
    signers.len() == signatures.len()
        && signers.iter().zip(signatures).all(|(signer, signature)| {
            let Value::Object(signer) = signer else {
                return false;
            };
            matches!(signer.get("alg"), Some(Value::String(alg)) if alg == signature.alg.as_str())
                && matches!(signer.get("kid"), Some(Value::String(kid)) if *kid == signature.kid)
        })
}

struct Claims {
    sub: String,
    iat: u64,
    exp: u64,
    ttl: Option<u64>,
    compressed: Vec<u8>,
}

impl Claims {
    fn read(mut payload: Members) -> Result<Self, FormatError> {
        let sub = match payload.remove("sub") {
            Some(Value::String(sub)) if !sub.is_empty() => sub,
            _ => return reject(StatusTokenReason::Sub),
        };
        let Some(iat) = kb_jwt::time(payload.remove("iat")) else {
            return reject(StatusTokenReason::Iat);
        };
        let Some(exp) = kb_jwt::time(payload.remove("exp")) else {
            return reject(StatusTokenReason::Exp);
        };
        if exp <= iat || exp - iat > MAX_LIFETIME {
            return reject(StatusTokenReason::Lifetime);
        }
        let ttl = match payload.remove("ttl") {
            None => None,
            Some(value) => match kb_jwt::time(Some(value)) {
                Some(ttl) if ttl > 0 => Some(ttl),
                _ => return reject(StatusTokenReason::Ttl),
            },
        };
        let Some(Value::Object(mut status_list)) = payload.remove("status_list") else {
            return reject(StatusTokenReason::StatusList);
        };
        if !matches!(status_list.remove("bits"), Some(Value::Int(bits)) if bits.get() == i64::from(BITS))
        {
            return reject(StatusTokenReason::Bits);
        }
        let Some(Value::String(lst)) = status_list.remove("lst") else {
            return reject(StatusTokenReason::Lst);
        };
        let compressed =
            base64url::decode(&lst).or_else(|_| reject(StatusTokenReason::ListEncoding))?;
        Ok(Self {
            sub,
            iat,
            exp,
            ttl,
            compressed,
        })
    }

    fn into_token(self, form: TokenForm, signatures: Vec<StatusSignature>) -> StatusListToken {
        StatusListToken {
            form,
            signatures,
            sub: self.sub,
            iat: self.iat,
            exp: self.exp,
            ttl: self.ttl,
            compressed: self.compressed,
        }
    }
}

fn inflate(compressed: &[u8]) -> Result<Vec<u8>, FormatError> {
    if compressed.is_empty() {
        return reject(StatusTokenReason::ListEmpty);
    }
    let [cmf, flg, ..] = compressed else {
        return reject(StatusTokenReason::ListNotZlib);
    };
    if cmf & 0x0f != 8
        || cmf >> 4 > 7
        || (u16::from(*cmf) * 256 + u16::from(*flg)).rem_euclid(31) != 0
    {
        return reject(StatusTokenReason::ListNotZlib);
    }
    if flg & 0x20 != 0 {
        return reject(StatusTokenReason::ListDictionary);
    }
    let flags = inflate_flags::TINFL_FLAG_PARSE_ZLIB_HEADER
        | inflate_flags::TINFL_FLAG_USING_NON_WRAPPING_OUTPUT_BUF;
    let mut state = Box::<DecompressorOxide>::default();
    let mut out = vec![0_u8; compressed.len().saturating_mul(2).clamp(64, MAX_LIST_BYTES)];
    let (mut read, mut written) = (0, 0);
    loop {
        let (status, used, wrote) = decompress(
            &mut state,
            compressed.get(read..).unwrap_or_default(),
            &mut out,
            written,
            flags,
        );
        read += used;
        written += wrote;
        match status {
            TINFLStatus::Done => break,
            TINFLStatus::HasMoreOutput => {
                let grown = out.len().saturating_mul(2).min(MAX_LIST_BYTES);
                if grown <= out.len() {
                    return reject(StatusTokenReason::ListTooLarge);
                }
                out.resize(grown, 0);
            }
            TINFLStatus::Adler32Mismatch => return reject(StatusTokenReason::ListChecksum),
            _ => return reject(StatusTokenReason::ListCorrupt),
        }
    }
    if read != compressed.len() {
        return reject(StatusTokenReason::ListTrailing);
    }
    if written == 0 {
        return reject(StatusTokenReason::ListEmpty);
    }
    out.truncate(written);
    out.shrink_to_fit();
    Ok(out)
}
