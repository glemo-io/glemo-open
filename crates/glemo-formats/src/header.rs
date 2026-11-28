//! The protected header of a receipt signature (profile sections 2.2 and 3.1.2).

use crate::FormatError;
use crate::json::{self, Value};
use alloc::collections::{BTreeMap, BTreeSet};
use alloc::string::String;
use alloc::vec::Vec;
use core::fmt;
use core::str::FromStr;

/// The only `typ` a receipt signature may carry.
pub const RECEIPT_TYP: &str = "glemo-receipt+jwt";
/// The only `cty` a receipt signature may carry.
pub const RECEIPT_CTY: &str = "glemo-receipt-claims+json";

const FORBIDDEN: [&str; 3] = ["x5c", "jku", "jwk"];
const UNDERSTOOD_CRIT: [&str; 0] = [];

/// A signature algorithm of the closed list in profile section 3.1.2.
///
/// `ML-DSA-65-ES256` is reserved and `ES384`, `ES512`, `RS*`, `PS*`, `HS*` and `none` are prohibited, so none of
/// them has a variant.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum Alg {
    /// `ES256`: ECDSA over P-256 with SHA-256.
    Es256,
    /// `ML-DSA-65`: the post-quantum component of a receipt.
    MlDsa65,
    /// `EdDSA`: Ed25519, only as the declared fallback for `ES256`.
    EdDsa,
}

impl Alg {
    /// The JOSE `alg` name.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Es256 => "ES256",
            Self::MlDsa65 => "ML-DSA-65",
            Self::EdDsa => "EdDSA",
        }
    }
}

impl fmt::Display for Alg {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for Alg {
    type Err = FormatError;

    /// Matches the JOSE name exactly, with the case of the registry.
    ///
    /// # Errors
    ///
    /// Returns [`FormatError::AlgNotAllowed`] for any other text.
    fn from_str(name: &str) -> Result<Self, FormatError> {
        match name {
            "ES256" => Ok(Self::Es256),
            "ML-DSA-65" => Ok(Self::MlDsa65),
            "EdDSA" => Ok(Self::EdDsa),
            _ => Err(FormatError::AlgNotAllowed),
        }
    }
}

/// A protected header that passed the checks of profile section 3.2 step 2.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct ProtectedHeader {
    /// The algorithm, taken from the header and never from the key.
    pub alg: Alg,
    /// The key identifier, a JWK thumbprint that a later step resolves in the trust bundle.
    pub kid: String,
    /// Always [`RECEIPT_TYP`].
    pub typ: String,
    /// Always [`RECEIPT_CTY`].
    pub cty: String,
    /// The critical extension parameters, all of which this implementation understands.
    ///
    /// Version 1 defines no extension parameter, so a header that lists any is rejected and this is empty.
    pub crit: Vec<String>,
    names: BTreeSet<String>,
}

impl ProtectedHeader {
    /// Parses the decoded `protected` member of one signature and applies the checks of step 2 in order: `typ`,
    /// `cty`, `alg`, `kid`, the forbidden members and `crit`.
    ///
    /// Members that are neither listed in section 2.2 nor named by `crit` are ignored. A missing or non-string
    /// `typ`, `cty` or `alg` is reported like a wrong one.
    ///
    /// # Errors
    ///
    /// - [`FormatError::Parse`] if `bytes` are not one JSON object, or `kid` is missing or not a string.
    /// - [`FormatError::Typ`] if `typ` or `cty` is not the receipt value.
    /// - [`FormatError::AlgNotAllowed`] if `alg` is not in the closed list.
    /// - [`FormatError::HeaderForbidden`] if `x5c`, `jku` or `jwk` is present, whatever its value.
    /// - [`FormatError::CritUnsupported`] if `crit` is present and is not a non-empty array of understood names.
    pub fn parse(bytes: &[u8]) -> Result<Self, FormatError> {
        let Ok(Value::Object(mut members)) = json::parse(bytes) else {
            return Err(FormatError::Parse);
        };
        let names: BTreeSet<String> = members.keys().cloned().collect();
        let typ = fixed(members.remove("typ"), RECEIPT_TYP)?;
        let cty = fixed(members.remove("cty"), RECEIPT_CTY)?;
        let alg = match members.remove("alg") {
            Some(Value::String(name)) => name.parse()?,
            _ => return Err(FormatError::AlgNotAllowed),
        };
        let Some(Value::String(kid)) = members.remove("kid") else {
            return Err(FormatError::Parse);
        };
        if FORBIDDEN.iter().any(|name| members.contains_key(*name)) {
            return Err(FormatError::HeaderForbidden);
        }
        let crit = match members.remove("crit") {
            None => Vec::new(),
            Some(value) => understood(value)?,
        };
        Ok(Self {
            alg,
            kid,
            typ,
            cty,
            crit,
            names,
        })
    }

    /// Checks the unprotected header of the same signature against the rules of RFC 7515 and profile section 2.2.
    ///
    /// # Errors
    ///
    /// In this order: [`FormatError::HeaderForbidden`] if `x5c`, `jku` or `jwk` is present, whatever its value;
    /// [`FormatError::CritUnsupported`] if `crit` is present, because it is only meaningful in a protected header;
    /// [`FormatError::Parse`] if a name is also a member of the protected header (RFC 7515 section 5.2 step 5).
    pub(crate) fn admit_unprotected(
        &self,
        members: &BTreeMap<String, Value>,
    ) -> Result<(), FormatError> {
        if FORBIDDEN.iter().any(|name| members.contains_key(*name)) {
            return Err(FormatError::HeaderForbidden);
        }
        if members.contains_key("crit") {
            return Err(FormatError::CritUnsupported);
        }
        if members.keys().any(|name| self.names.contains(name)) {
            return Err(FormatError::Parse);
        }
        Ok(())
    }
}

fn fixed(value: Option<Value>, expected: &str) -> Result<String, FormatError> {
    match value {
        Some(Value::String(text)) if text == expected => Ok(text),
        _ => Err(FormatError::Typ),
    }
}

fn understood(value: Value) -> Result<Vec<String>, FormatError> {
    let Value::Array(items) = value else {
        return Err(FormatError::CritUnsupported);
    };
    if items.is_empty() {
        return Err(FormatError::CritUnsupported);
    }
    items
        .into_iter()
        .map(|item| match item {
            Value::String(name) if UNDERSTOOD_CRIT.contains(&name.as_str()) => Ok(name),
            _ => Err(FormatError::CritUnsupported),
        })
        .collect()
}
