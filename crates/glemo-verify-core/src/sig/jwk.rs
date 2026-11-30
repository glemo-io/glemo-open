use super::SigError;
use alloc::boxed::Box;
use alloc::collections::{BTreeMap, BTreeSet};
use alloc::format;
use alloc::string::String;
use core::fmt;
use glemo_formats::base64url;
use glemo_formats::header::{Alg, ProtectedHeader};
use glemo_formats::json::Value;
use ml_dsa::{KeyInit, MlDsa65 as Params, VerifyingKey as MlDsaKey};
use p256::ecdsa::VerifyingKey as EcKey;
use sha2::{Digest, Sha256};

const COORDINATE_LEN: usize = 32;
const ML_DSA_65_PUBLIC_KEY_LEN: usize = 1952;

pub(super) enum Material {
    Es256(Box<EcKey>),
    MlDsa65(Box<MlDsaKey<Params>>),
}

/// A public key of a signature algorithm of the receipt profile, with its RFC 7638 thumbprint.
#[derive(Clone)]
pub struct PublicKey {
    pub(super) material: Material,
    thumbprint: [u8; 32],
}

impl Clone for Material {
    fn clone(&self) -> Self {
        match self {
            Self::Es256(key) => Self::Es256(key.clone()),
            Self::MlDsa65(key) => Self::MlDsa65(key.clone()),
        }
    }
}

impl fmt::Debug for PublicKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PublicKey")
            .field("alg", &self.alg())
            .field("thumbprint", &self.thumbprint)
            .finish_non_exhaustive()
    }
}

impl PublicKey {
    /// Reads a public key from a JWK object.
    ///
    /// Two key types are accepted: `kty: "EC"` with `crv: "P-256"` and `alg: "ES256"` (RFC 7518 section 6.2), and
    /// `kty: "AKP"` with `alg: "ML-DSA-65"` (RFC 9964 section 3). The `alg` is required: the verifier never derives
    /// the algorithm from the key. Coordinates and `pub` must be canonical unpadded base64url of the exact length,
    /// and an EC point must be on the curve. Other members are ignored, except that `use` must be `sig`, `key_ops`
    /// must contain `verify` and no value twice, when present, and a `kid` must be the thumbprint of the key.
    ///
    /// The key does not choose the algorithm of a signature: the caller binds it to the signature header with
    /// [`check_header`](Self::check_header).
    ///
    /// # Errors
    ///
    /// - [`SigError::KeyMalformed`] for a missing (including `alg`), mistyped or badly encoded member, a repeated
    ///   `key_ops` value, a wrong length or a point off the curve.
    /// - [`SigError::KeyUnsupported`] for another `kty` or another curve.
    /// - [`SigError::KeyPrivate`] if `d` (EC) or `priv` (AKP) is present, whatever its value.
    /// - [`SigError::KeyUse`] if `use` or `key_ops` excludes verification.
    /// - [`SigError::AlgMismatch`] if an EC key has an `alg` other than `ES256`, or an AKP key one other than
    ///   `ML-DSA-65`.
    /// - [`SigError::KidMismatch`] if a `kid` member is not the thumbprint of the key.
    pub fn from_jwk(jwk: &Value) -> Result<Self, SigError> {
        let Value::Object(members) = jwk else {
            return Err(SigError::KeyMalformed);
        };
        let key = match string(members, "kty")? {
            "EC" => ec(members, true)?,
            "AKP" => akp(members)?,
            _ => return Err(SigError::KeyUnsupported),
        };
        check_declared(members, &key.thumbprint)?;
        Ok(key)
    }

    /// Reads the public key of a holder from a JWK object: the `cnf.jwk` of a receipt or the `jwk` of the header of a
    /// Key Binding JWT (RFC 9901 section 4.1.2, RFC 7800).
    ///
    /// The key must be `kty: "EC"` with `crv: "P-256"`, the key type of a Key Binding JWT signed with `ES256`. Unlike
    /// [`from_jwk`](Self::from_jwk), `alg` is optional, since RFC 7517 makes it so and the examples of RFC 9901 have
    /// none, but a present `alg` must be `ES256`; and a `kid` is only a label, so it is not compared with the
    /// thumbprint. Coordinates must be canonical unpadded base64url of 32 bytes and the point must be on the curve; `use`
    /// must be `sig` and `key_ops` must contain `verify` and no value twice, when present. Other members are ignored.
    ///
    /// Use [`from_jwk`](Self::from_jwk) for the keys of trust bundles and issuers: this reader is for the holder only.
    ///
    /// # Errors
    ///
    /// - [`SigError::KeyMalformed`] for a missing or mistyped member, a bad encoding, a wrong length, a point off the
    ///   curve or a repeated `key_ops` value.
    /// - [`SigError::KeyUnsupported`] for a key type other than `EC` or a curve other than `P-256`.
    /// - [`SigError::KeyPrivate`] if `d` is present, whatever its value.
    /// - [`SigError::KeyUse`] if `use` or `key_ops` excludes verification.
    /// - [`SigError::AlgMismatch`] if `alg` is present and is not `ES256`.
    pub fn from_holder_jwk(jwk: &Value) -> Result<Self, SigError> {
        let Value::Object(members) = jwk else {
            return Err(SigError::KeyMalformed);
        };
        if string(members, "kty")? != "EC" {
            return Err(SigError::KeyUnsupported);
        }
        let key = ec(members, false)?;
        check_use(members)?;
        Ok(key)
    }

    /// The algorithm this key verifies.
    #[must_use]
    pub const fn alg(&self) -> Alg {
        match self.material {
            Material::Es256(_) => Alg::Es256,
            Material::MlDsa65(_) => Alg::MlDsa65,
        }
    }

    /// Checks that this key is the one a signature header names, in the order of profile section 3.2 step 5: first the
    /// `kid`, then the `alg`.
    ///
    /// # Errors
    ///
    /// - [`SigError::KidMismatch`] if `header.kid` is not the thumbprint of this key.
    /// - [`SigError::AlgMismatch`] if `header.alg` is not the algorithm of this key.
    pub fn check_header(&self, header: &ProtectedHeader) -> Result<(), SigError> {
        if base64url::decode(&header.kid).as_deref() != Ok(self.thumbprint.as_slice()) {
            return Err(SigError::KidMismatch);
        }
        if header.alg != self.alg() {
            return Err(SigError::AlgMismatch);
        }
        Ok(())
    }
}

/// The JWK Thumbprint of `key` (RFC 7638) with SHA-256: over `crv`, `kty`, `x` and `y` for an EC key, and over `alg`,
/// `kty` and `pub` for an AKP key (RFC 9964 section 6). Its base64url encoding is the `kid`.
#[must_use]
pub fn thumbprint(key: &PublicKey) -> [u8; 32] {
    key.thumbprint
}

fn ec(members: &BTreeMap<String, Value>, require_alg: bool) -> Result<PublicKey, SigError> {
    reject_private(members, "d")?;
    if string(members, "crv")? != "P-256" {
        return Err(SigError::KeyUnsupported);
    }
    match members.get("alg") {
        Some(Value::String(alg)) if alg == "ES256" => {}
        Some(Value::String(_)) => return Err(SigError::AlgMismatch),
        None if !require_alg => {}
        _ => return Err(SigError::KeyMalformed),
    }
    let (x_text, x) = coordinate(members, "x")?;
    let (y_text, y) = coordinate(members, "y")?;

    let mut point = [0u8; 1 + 2 * COORDINATE_LEN];
    point[0] = 4;
    point[1..=COORDINATE_LEN].copy_from_slice(&x);
    point[1 + COORDINATE_LEN..].copy_from_slice(&y);
    let key = EcKey::from_sec1_bytes(&point).map_err(|_| SigError::KeyMalformed)?;

    let canonical = format!(r#"{{"crv":"P-256","kty":"EC","x":"{x_text}","y":"{y_text}"}}"#);
    Ok(PublicKey {
        material: Material::Es256(Box::new(key)),
        thumbprint: Sha256::digest(canonical.as_bytes()).into(),
    })
}

fn akp(members: &BTreeMap<String, Value>) -> Result<PublicKey, SigError> {
    reject_private(members, "priv")?;
    match members.get("alg") {
        Some(Value::String(alg)) if alg == "ML-DSA-65" => {}
        Some(Value::String(_)) => return Err(SigError::AlgMismatch),
        _ => return Err(SigError::KeyMalformed),
    }
    let text = string(members, "pub")?;
    let bytes = base64url::decode(text).map_err(|_| SigError::KeyMalformed)?;
    if bytes.len() != ML_DSA_65_PUBLIC_KEY_LEN {
        return Err(SigError::KeyMalformed);
    }
    let key = MlDsaKey::<Params>::new_from_slice(&bytes).map_err(|_| SigError::KeyMalformed)?;

    let canonical = format!(r#"{{"alg":"ML-DSA-65","kty":"AKP","pub":"{text}"}}"#);
    Ok(PublicKey {
        material: Material::MlDsa65(Box::new(key)),
        thumbprint: Sha256::digest(canonical.as_bytes()).into(),
    })
}

fn string<'a>(members: &'a BTreeMap<String, Value>, name: &str) -> Result<&'a str, SigError> {
    match members.get(name) {
        Some(Value::String(text)) => Ok(text),
        _ => Err(SigError::KeyMalformed),
    }
}

fn coordinate<'a>(
    members: &'a BTreeMap<String, Value>,
    name: &str,
) -> Result<(&'a str, [u8; COORDINATE_LEN]), SigError> {
    let text = string(members, name)?;
    let bytes = base64url::decode(text).map_err(|_| SigError::KeyMalformed)?;
    let bytes =
        <[u8; COORDINATE_LEN]>::try_from(bytes.as_slice()).map_err(|_| SigError::KeyMalformed)?;
    Ok((text, bytes))
}

fn reject_private(members: &BTreeMap<String, Value>, name: &str) -> Result<(), SigError> {
    if members.contains_key(name) {
        Err(SigError::KeyPrivate)
    } else {
        Ok(())
    }
}

/// The members of a JWK that declare how the key may be used and what it is called: `use`, `key_ops` and `kid`.
///
/// `use` must be `sig`, `key_ops` must contain `verify` and no value twice, and a `kid` must be the base64url of
/// `thumbprint`, when present. The checks do not depend on the key type, so a key of an algorithm that has no backend
/// here is held to the same rules.
pub(crate) fn check_declared(
    members: &BTreeMap<String, Value>,
    thumbprint: &[u8; 32],
) -> Result<(), SigError> {
    check_use(members)?;
    match members.get("kid") {
        None => Ok(()),
        Some(Value::String(kid)) => {
            if base64url::decode(kid).as_deref() == Ok(thumbprint.as_slice()) {
                Ok(())
            } else {
                Err(SigError::KidMismatch)
            }
        }
        Some(_) => Err(SigError::KeyMalformed),
    }
}

fn check_use(members: &BTreeMap<String, Value>) -> Result<(), SigError> {
    match members.get("use") {
        None => {}
        Some(Value::String(usage)) if usage == "sig" => {}
        Some(Value::String(_)) => return Err(SigError::KeyUse),
        Some(_) => return Err(SigError::KeyMalformed),
    }
    match members.get("key_ops") {
        None => Ok(()),
        Some(Value::Array(operations)) => {
            let mut verify = false;
            let mut seen = BTreeSet::new();
            for operation in operations {
                let Value::String(operation) = operation else {
                    return Err(SigError::KeyMalformed);
                };
                if !seen.insert(operation) {
                    return Err(SigError::KeyMalformed);
                }
                verify |= operation == "verify";
            }
            if verify {
                Ok(())
            } else {
                Err(SigError::KeyUse)
            }
        }
        Some(_) => Err(SigError::KeyMalformed),
    }
}
