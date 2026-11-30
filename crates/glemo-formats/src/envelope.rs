//! The JWS JSON General Serialization of a receipt (RFC 7515 section 7.2.1, profile section 2.1).

use crate::FormatError;
use crate::base64url;
use crate::header::ProtectedHeader;
use crate::json::{self, Value};
use alloc::collections::BTreeMap;
use alloc::string::String;
use alloc::vec::Vec;

/// The largest receipt object a verifier reads, 256 KiB (profile section 2.8).
pub const MAX_ENVELOPE_BYTES: usize = 256 * 1024;

type Members = BTreeMap<String, Value>;

/// A receipt envelope after steps 1 and 2 of profile section 3.2: its structure is sound and every protected header
/// is acceptable. No signature has been checked and the payload has not been interpreted.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Envelope {
    payload_b64: String,
    payload: Vec<u8>,
    signatures: Vec<Signature>,
    unprotected: UnprotectedHeader,
    kb_jwt_misplaced: bool,
}

/// One entry of `signatures`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Signature {
    protected_b64: String,
    header: ProtectedHeader,
    signature: Vec<u8>,
}

/// The unprotected members of profile section 2.1, which a verifier reads only from `signatures[0].header`.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct UnprotectedHeader {
    disclosures: Option<Vec<String>>,
    kb_jwt: Option<String>,
    receipts: Option<Vec<String>>,
}

impl Envelope {
    /// Parses `bytes` as a receipt and applies steps 1 and 2 of profile section 3.2.
    ///
    /// The size limit is checked before anything is parsed. Step 1 then runs over every signature before step 2
    /// looks at any protected header, so a structural error is reported ahead of a header error whatever their
    /// position. Members the profile does not define are ignored, as RFC 7515 requires, at the top level, in a
    /// signature entry and in a protected header.
    ///
    /// `disclosures` and `kb_jwt` are defined only in the first unprotected `header` (RFC 9901 sections 8.1 and 8.3),
    /// and a copy anywhere else is never read, but it is not ignored: a `disclosures` member at the top level, directly
    /// in a signature entry or in the `header` of a later signature is an error here, and a `kb_jwt` member at the top
    /// level, directly in a signature entry or in the `header` of a later signature is recorded by
    /// [`Envelope::kb_jwt_misplaced`], which the verifier fails at step 9. The one place where a `kb_jwt` is ignored is
    /// a protected header: RFC 9901 section 8.1 defines it only as an unprotected parameter, and the issuer signs that
    /// text, so it cannot bind the signature it is in. A `receipts` member outside the first header is ignored.
    ///
    /// The flattened syntax is also refused: RFC 7515 section 7.2.2 forbids `signatures` there, so an object that has
    /// `signatures` and also a top-level `protected`, `header` or `signature` is malformed, and a reader of the
    /// flattened form could take other `disclosures` or `kb_jwt` from it than this one does. Every parser error inside
    /// the envelope, including a number that is not a plain integer, is [`FormatError::Parse`].
    ///
    /// # Errors
    ///
    /// - [`FormatError::Size`] if `bytes` is longer than [`MAX_ENVELOPE_BYTES`].
    /// - [`FormatError::Parse`] if the text is not one JSON object with a string `payload` and a non-empty
    ///   `signatures` array whose entries have base64url `protected` and `signature` strings and, when present, an
    ///   object `header`; or if the object also has a top-level `protected`, `header` or `signature` member, of any
    ///   type; or if `disclosures`, `kb_jwt` or `receipts` in `signatures[0].header` has the wrong type;
    ///   or if a `disclosures` member of any type is at the top level, directly in a signature entry or in the
    ///   `header` of a later signature, which RFC 9901 section 8.3 allows only in the first header; or if a protected
    ///   header is not valid as [`ProtectedHeader::parse`] requires.
    /// - The header errors of [`ProtectedHeader::parse`], for the first signature that fails.
    /// - For each signature, after its protected header, the errors of its unprotected `header` (any index):
    ///   [`FormatError::HeaderForbidden`] for `x5c`, `jku` or `jwk`, [`FormatError::CritUnsupported`] for `crit`
    ///   (RFC 7515 section 4.1.11 requires it to be protected), and [`FormatError::Parse`] for a name that is also in
    ///   the protected header of the same signature (RFC 7515 section 5.2 step 5).
    pub fn parse(bytes: &[u8]) -> Result<Self, FormatError> {
        if bytes.len() > MAX_ENVELOPE_BYTES {
            return Err(FormatError::Size);
        }
        let Ok(Value::Object(mut members)) = json::parse(bytes) else {
            return Err(FormatError::Parse);
        };
        let payload_b64 = string(members.remove("payload"))?;
        let Some(Value::Array(entries)) = members.remove("signatures") else {
            return Err(FormatError::Parse);
        };
        if ["protected", "header", "signature", "disclosures"]
            .iter()
            .any(|name| members.contains_key(*name))
        {
            return Err(FormatError::Parse);
        }
        if entries.is_empty() {
            return Err(FormatError::Parse);
        }
        let payload = decode(&payload_b64)?;
        let mut unprotected = UnprotectedHeader::default();
        let mut kb_jwt_misplaced = members.contains_key("kb_jwt");
        let mut pending = Vec::with_capacity(entries.len());
        for (index, entry) in entries.into_iter().enumerate() {
            let Value::Object(mut entry) = entry else {
                return Err(FormatError::Parse);
            };
            let protected_b64 = string(entry.remove("protected"))?;
            let protected = decode(&protected_b64)?;
            let signature = decode(&string(entry.remove("signature"))?)?;
            if entry.contains_key("disclosures") {
                return Err(FormatError::Parse);
            }
            kb_jwt_misplaced |= entry.contains_key("kb_jwt");
            let header = match entry.remove("header") {
                None => None,
                Some(Value::Object(header)) => Some(header),
                Some(_) => return Err(FormatError::Parse),
            };
            if let (0, Some(header)) = (index, &header) {
                unprotected = UnprotectedHeader::from_members(header)?;
            }
            if let (true, Some(header)) = (index > 0, &header) {
                if header.contains_key("disclosures") {
                    return Err(FormatError::Parse);
                }
                kb_jwt_misplaced |= header.contains_key("kb_jwt");
            }
            pending.push((protected_b64, protected, signature, header));
        }
        let mut signatures = Vec::with_capacity(pending.len());
        for (protected_b64, protected, signature, header) in pending {
            let protected_header = ProtectedHeader::parse(&protected)?;
            if let Some(header) = &header {
                protected_header.admit_unprotected(header)?;
            }
            signatures.push(Signature {
                protected_b64,
                header: protected_header,
                signature,
            });
        }
        Ok(Self {
            payload_b64,
            payload,
            signatures,
            unprotected,
            kb_jwt_misplaced,
        })
    }

    /// The decoded payload bytes, which step 3 parses.
    #[must_use]
    pub fn payload(&self) -> &[u8] {
        &self.payload
    }

    /// The payload exactly as it appeared in the object.
    #[must_use]
    pub fn payload_b64(&self) -> &str {
        &self.payload_b64
    }

    /// The signatures in the order they appeared, never empty.
    #[must_use]
    pub fn signatures(&self) -> &[Signature] {
        &self.signatures
    }

    /// The unprotected members read from `signatures[0].header`.
    ///
    /// Copies elsewhere are not read, and each is handled as its member requires: `receipts` is ignored, whatever its
    /// type; `disclosures` is [`FormatError::Parse`] when the envelope is parsed; and a `kb_jwt` is recorded by
    /// [`Envelope::kb_jwt_misplaced`], which the verifier fails at step 9, except in a protected header, where it is
    /// ignored.
    #[must_use]
    pub fn unprotected(&self) -> &UnprotectedHeader {
        &self.unprotected
    }

    /// Whether a `kb_jwt` member, of any type, is at the top level of the object, directly in a signature entry or in
    /// the `header` of a signature after the first.
    ///
    /// RFC 9901 section 8.3 allows `kb_jwt` only in the first unprotected header. The envelope does not reject it,
    /// because a receipt with no `cnf` is verified without one; the verifier must not ignore it. A `kb_jwt` inside a
    /// protected header is not recorded: RFC 9901 section 8.1 defines the member only for the unprotected header.
    #[must_use]
    pub const fn kb_jwt_misplaced(&self) -> bool {
        self.kb_jwt_misplaced
    }

    /// The JWS signing input of signature `index`: its `protected` text, a dot and the `payload` text, as received.
    ///
    /// Returns `None` if there is no such signature.
    #[must_use]
    pub fn signing_input(&self, index: usize) -> Option<Vec<u8>> {
        let signature = self.signatures.get(index)?;
        let mut input =
            Vec::with_capacity(signature.protected_b64.len() + 1 + self.payload_b64.len());
        input.extend_from_slice(signature.protected_b64.as_bytes());
        input.push(b'.');
        input.extend_from_slice(self.payload_b64.as_bytes());
        Some(input)
    }
}

impl Signature {
    /// The validated protected header.
    #[must_use]
    pub fn header(&self) -> &ProtectedHeader {
        &self.header
    }

    /// The `protected` member exactly as it appeared in the object.
    #[must_use]
    pub fn protected_b64(&self) -> &str {
        &self.protected_b64
    }

    /// The decoded signature bytes.
    #[must_use]
    pub fn signature(&self) -> &[u8] {
        &self.signature
    }
}

impl UnprotectedHeader {
    fn from_members(members: &Members) -> Result<Self, FormatError> {
        Ok(Self {
            disclosures: members
                .get("disclosures")
                .cloned()
                .map(strings)
                .transpose()?,
            kb_jwt: members
                .get("kb_jwt")
                .cloned()
                .map(|value| string(Some(value)))
                .transpose()?,
            receipts: members.get("receipts").cloned().map(strings).transpose()?,
        })
    }

    /// The `disclosures` array, if present.
    #[must_use]
    pub fn disclosures(&self) -> Option<&[String]> {
        self.disclosures.as_deref()
    }

    /// The `kb_jwt` string, if present.
    #[must_use]
    pub fn kb_jwt(&self) -> Option<&str> {
        self.kb_jwt.as_deref()
    }

    /// The `receipts` array, if present.
    #[must_use]
    pub fn receipts(&self) -> Option<&[String]> {
        self.receipts.as_deref()
    }
}

fn string(value: Option<Value>) -> Result<String, FormatError> {
    match value {
        Some(Value::String(text)) => Ok(text),
        _ => Err(FormatError::Parse),
    }
}

fn strings(value: Value) -> Result<Vec<String>, FormatError> {
    let Value::Array(items) = value else {
        return Err(FormatError::Parse);
    };
    items.into_iter().map(|item| string(Some(item))).collect()
}

fn decode(text: &str) -> Result<Vec<u8>, FormatError> {
    base64url::decode(text).map_err(|_| FormatError::Parse)
}
