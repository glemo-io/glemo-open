//! The trust bundle (profile section 3.3.2): the JWS General envelope of `typ` `glemo-trust-bundle+jwt` and the model
//! of its payload.
//!
//! [`BundleEnvelope::parse`] reads the envelope and [`BundleClaims::parse`] reads the payload and applies every rule
//! that can be decided without a key: the canonical form, the profile, `exp` at most 90 days after `iat`, the shape of
//! every member and the uniqueness of names and `kid`s. The rules that need a key, the root signatures, the
//! thumbprint of each `kid`, the version chain and the clock, belong to the verification core.
//!
//! Only the first violation in reading order is reported: a trust root is accepted whole or not at all. The one
//! exception is an overlap of `status_list_issuers` prefixes, checked once every entry of that list has been read and
//! before the members that follow it: among overlapping neighbours in byte order, each pair is named by its entry of
//! the higher index, and the lowest of those is reported.

use crate::base64url;
use crate::claims::{
    AttestorRole, CosignerRole, Digest, Tee, is_https_issuer, is_https_uri, is_version_part,
};
use crate::header::Alg;
use crate::json::{self, Value};
use crate::{Code, FormatError, jcs};
use alloc::collections::{BTreeMap, BTreeSet};
use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;
use core::fmt;

/// The `typ` of a trust bundle signature.
pub const TYP: &str = "glemo-trust-bundle+jwt";

/// The largest bundle object a verifier reads, 1 MiB.
///
/// The profile gives no limit for a bundle. Receipts are limited to 256 KiB; a bundle carries the public keys of every
/// role, ML-DSA-65 ones take about 2.6 KiB each, and it is the only object that grows with the ecosystem.
pub const MAX_BUNDLE_BYTES: usize = 1024 * 1024;

/// The longest life of a bundle, 90 days in seconds (profile section 3.3.2).
pub const MAX_LIFETIME: u64 = 90 * 24 * 60 * 60;

const PROFILE_PREFIX: &str = "glemo-trust-bundle/";
const MAX_LABEL_BYTES: usize = 256;
const FORBIDDEN: [&str; 3] = ["x5c", "jku", "jwk"];
const UNDERSTOOD: [&str; 14] = [
    "profile",
    "version",
    "iat",
    "exp",
    "root_keys",
    "issuers",
    "logs",
    "witnesses",
    "witness_policy",
    "attestors",
    "status_list_issuers",
    "verifier_releases",
    "deciders",
    "cosigners",
];

type Members = BTreeMap<String, Value>;

/// Why a trust bundle was rejected: the registry code, the JSON Pointer (RFC 6901) of the offending member and a fixed
/// description of the rule.
///
/// The verifier reports every trust bundle error as a trust error, exit code 4 of profile section 6.4.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct BundleError {
    /// The registry code the rejection is reported under.
    pub code: Code,
    /// The JSON Pointer of the offending member of the payload or of the envelope, empty for the whole object.
    pub path: String,
    /// A short, fixed description of the rule.
    pub detail: &'static str,
}

impl BundleError {
    /// A rejection under `code` at `path`.
    #[must_use]
    pub fn new(code: Code, path: impl Into<String>, detail: &'static str) -> Self {
        Self {
            code,
            path: path.into(),
            detail,
        }
    }
}

impl fmt::Display for BundleError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{} at {:?}: {}", self.code, self.path, self.detail)
    }
}

impl core::error::Error for BundleError {}

fn fail<T>(code: Code, at: &str, detail: &'static str) -> Result<T, BundleError> {
    Err(BundleError::new(code, at, detail))
}

fn schema<T>(at: &str, detail: &'static str) -> Result<T, BundleError> {
    fail(Code::Schema, at, detail)
}

/// A trust bundle envelope after the structural checks: a JWS JSON General Serialization object whose protected
/// headers are acceptable for a trust bundle. No signature has been checked and the payload has not been read.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BundleEnvelope {
    payload_b64: String,
    payload: Vec<u8>,
    signatures: Vec<BundleSignature>,
}

/// One entry of the `signatures` of a trust bundle.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BundleSignature {
    protected_b64: String,
    alg: Alg,
    kid: String,
    signature: Vec<u8>,
}

impl BundleEnvelope {
    /// Parses `bytes` as a trust bundle object.
    ///
    /// The size limit is checked before anything is parsed. The structure of every signature is read before any
    /// protected header, so a structural error is reported ahead of a header error whatever their position. The
    /// protected header must carry `typ` [`TYP`], an `alg` of the closed list of profile section 3.1.2 and a `kid`, and
    /// no `x5c`, `jku`, `jwk` or `crit`: the profile defines no critical parameter for a bundle. Members it does not
    /// define, `cty` among them, are ignored. The unprotected `header` of each signature is held to the same rules and
    /// may not repeat a name of the protected header (RFC 7515 section 5.2 step 5).
    ///
    /// # Errors
    ///
    /// - [`Code::Size`] if `bytes` is longer than [`MAX_BUNDLE_BYTES`].
    /// - [`Code::Parse`] if the text is not one JSON object with a string `payload` and a non-empty `signatures` array
    ///   whose entries have base64url `protected` and `signature` strings and, when present, an object `header`; or if
    ///   a protected header is not a JSON object with a string `kid`; or if an unprotected header repeats a name.
    /// - [`Code::Typ`] if a protected `typ` is not [`TYP`].
    /// - [`Code::AlgNotAllowed`] if a protected `alg` is not in the closed list.
    /// - [`Code::HeaderForbidden`] for `x5c`, `jku` or `jwk` in either header.
    /// - [`Code::CritUnsupported`] for `crit` in either header.
    pub fn parse(bytes: &[u8]) -> Result<Self, BundleError> {
        if bytes.len() > MAX_BUNDLE_BYTES {
            return fail(Code::Size, "", "the object is larger than 1 MiB");
        }
        let Ok(Value::Object(mut members)) = json::parse(bytes) else {
            return fail(
                Code::Parse,
                "",
                "not a JWS JSON General Serialization object",
            );
        };
        let payload_b64 = take_text(&mut members, "payload", "/payload")?;
        let payload = decode(&payload_b64, "/payload")?;
        let Some(Value::Array(entries)) = members.remove("signatures") else {
            return fail(Code::Parse, "/signatures", "must be an array");
        };
        if entries.is_empty() {
            return fail(Code::Parse, "/signatures", "must not be empty");
        }
        let mut pending = Vec::with_capacity(entries.len());
        for (index, entry) in entries.into_iter().enumerate() {
            let at = format!("/signatures/{index}");
            let Value::Object(mut entry) = entry else {
                return fail(Code::Parse, &at, "must be an object");
            };
            let protected_b64 = take_text(&mut entry, "protected", &format!("{at}/protected"))?;
            let protected = decode(&protected_b64, &format!("{at}/protected"))?;
            let signature = decode(
                &take_text(&mut entry, "signature", &format!("{at}/signature"))?,
                &format!("{at}/signature"),
            )?;
            let header = match entry.remove("header") {
                None => None,
                Some(Value::Object(header)) => Some(header),
                Some(_) => return fail(Code::Parse, &format!("{at}/header"), "must be an object"),
            };
            pending.push((at, protected_b64, protected, signature, header));
        }
        let mut signatures = Vec::with_capacity(pending.len());
        for (at, protected_b64, protected, signature, header) in pending {
            let (alg, kid, names) = protected_header(&protected, &at)?;
            if let Some(header) = &header {
                unprotected_header(header, &names, &at)?;
            }
            signatures.push(BundleSignature {
                protected_b64,
                alg,
                kid,
                signature,
            });
        }
        Ok(Self {
            payload_b64,
            payload,
            signatures,
        })
    }

    /// The decoded payload bytes, which [`BundleClaims::parse`] reads.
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
    pub fn signatures(&self) -> &[BundleSignature] {
        &self.signatures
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

impl BundleSignature {
    /// The `alg` of the protected header, taken from the header and never from a key.
    #[must_use]
    pub const fn alg(&self) -> Alg {
        self.alg
    }

    /// The `kid` of the protected header.
    #[must_use]
    pub fn kid(&self) -> &str {
        &self.kid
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

fn take_text(members: &mut Members, name: &str, at: &str) -> Result<String, BundleError> {
    match members.remove(name) {
        Some(Value::String(text)) => Ok(text),
        _ => fail(Code::Parse, at, "must be a string"),
    }
}

fn decode(text: &str, at: &str) -> Result<Vec<u8>, BundleError> {
    match base64url::decode(text) {
        Ok(bytes) => Ok(bytes),
        Err(_) => fail(Code::Parse, at, "not canonical unpadded base64url"),
    }
}

fn protected_header(
    bytes: &[u8],
    at: &str,
) -> Result<(Alg, String, BTreeSet<String>), BundleError> {
    let at = format!("{at}/protected");
    let Ok(Value::Object(mut members)) = json::parse(bytes) else {
        return fail(Code::Parse, &at, "not a JSON object");
    };
    let names: BTreeSet<String> = members.keys().cloned().collect();
    match members.remove("typ") {
        Some(Value::String(typ)) if typ == TYP => {}
        _ => return fail(Code::Typ, &at, "typ is not glemo-trust-bundle+jwt"),
    }
    let alg = match members.remove("alg") {
        Some(Value::String(name)) => match name.parse::<Alg>() {
            Ok(alg) => alg,
            Err(_) => return fail(Code::AlgNotAllowed, &at, "alg is not in the closed list"),
        },
        _ => return fail(Code::AlgNotAllowed, &at, "alg is not in the closed list"),
    };
    let Some(Value::String(kid)) = members.remove("kid") else {
        return fail(Code::Parse, &at, "kid must be a string");
    };
    if FORBIDDEN.iter().any(|name| members.contains_key(*name)) {
        return fail(Code::HeaderForbidden, &at, "x5c, jku and jwk are forbidden");
    }
    if members.contains_key("crit") {
        return fail(
            Code::CritUnsupported,
            &at,
            "no critical parameter is understood",
        );
    }
    Ok((alg, kid, names))
}

fn unprotected_header(
    members: &Members,
    protected: &BTreeSet<String>,
    at: &str,
) -> Result<(), BundleError> {
    let at = format!("{at}/header");
    if FORBIDDEN.iter().any(|name| members.contains_key(*name)) {
        return fail(Code::HeaderForbidden, &at, "x5c, jku and jwk are forbidden");
    }
    if members.contains_key("crit") {
        return fail(
            Code::CritUnsupported,
            &at,
            "crit is meaningful only in a protected header",
        );
    }
    if members.keys().any(|name| protected.contains(name)) {
        return fail(
            Code::Parse,
            &at,
            "a name is also a member of the protected header",
        );
    }
    Ok(())
}

/// A value of a closed list that a later minor version of the profile may extend (profile section 1.4).
///
/// A name this crate does not know is kept as written, so a bundle that lists it is still accepted and only what
/// depends on the name fails.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Extensible<T> {
    /// A value of the list this crate implements.
    Known(T),
    /// A name of a later minor version.
    Other(String),
}

impl<T> Extensible<T> {
    /// The value if this crate knows it.
    #[must_use]
    pub const fn known(&self) -> Option<&T> {
        match self {
            Self::Known(value) => Some(value),
            Self::Other(_) => None,
        }
    }
}

/// An entry of `root_keys`: a key that signs trust bundles.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct RootKey {
    /// The RFC 7638 thumbprint of the key, as written.
    pub kid: String,
    /// The algorithm of the key.
    pub alg: Alg,
    /// The public key as a JWK.
    pub jwk: Value,
}

/// A key of any role other than root, with its validity.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct Key {
    /// The RFC 7638 thumbprint of the key, as written.
    pub kid: String,
    /// The algorithm of the key, as written. A name that this crate does not know is kept when the profile minor
    /// version is above 0.
    pub alg: Extensible<Alg>,
    /// The public key as a JWK.
    pub jwk: Value,
    /// The first second at which the key is valid, in NumericDate seconds.
    pub nbf: u64,
    /// The last second at which the key is valid, in NumericDate seconds.
    pub exp: u64,
    /// The estimated time of compromise, if the key was revoked (profile section 3.5).
    pub revoked_at: Option<u64>,
    /// The hash of the `key` leaf that registered the key in the log, required for an issuer key.
    pub key_leaf_hash: Option<Digest>,
}

/// An entry of `issuers`.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct Issuer {
    /// The issuer URL, as in the `iss` claim of a receipt.
    pub iss: String,
    /// The keys that sign receipts for it.
    pub keys: Vec<Key>,
}

/// An entry of `logs`.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct Log {
    /// The identifier of the log, as in a checkpoint.
    pub log_id: String,
    /// The origin line of the log.
    pub origin: String,
    /// The keys that sign its checkpoints and inclusion receipts.
    pub keys: Vec<Key>,
    /// The longest time in seconds between accepting a leaf and publishing a checkpoint that holds it.
    pub max_merge_delay: u64,
    /// The time in seconds between checkpoints.
    pub checkpoint_interval: u64,
}

/// An entry of `witnesses`.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct Witness {
    /// The identifier of the witness, which `witness_policy.of` names.
    pub id: String,
    /// The keys that co-sign checkpoints.
    pub keys: Vec<Key>,
}

/// `witness_policy`: how many of which witnesses must co-sign a checkpoint for it to count as witnessed.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct WitnessPolicy {
    /// The number of co-signatures required, from 1 to the number of witnesses named.
    pub threshold: u32,
    /// The witnesses that count, each the `id` of an entry of `witnesses`.
    pub of: Vec<String>,
}

/// An entry of `attestors`: the key of an attestor with its operator and the measurements it was registered with.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct AttestorKey {
    /// The attestor key and its validity.
    pub key: Key,
    /// The role of the attestor.
    pub role: Extensible<AttestorRole>,
    /// The operator running it.
    pub operator: String,
    /// The environment it runs in and the hash of its measurements.
    pub tee: Tee,
}

/// An entry of `status_list_issuers`.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct StatusListIssuer {
    /// The issuer URL of the status list tokens.
    pub iss: String,
    /// The URI that every list it issues starts with: an https URI that ends in a slash and has no query or fragment,
    /// and that is not a prefix of, or equal to, the `uri_prefix` of another entry, so that one entry covers a list. It
    /// is in one spelling: no percent-encoded octet, a host named by a DNS name whose last label does not begin with a
    /// digit (never an address), no empty, `.` or `..` path segment, and no port 443 or port with a leading zero.
    pub uri_prefix: String,
    /// The keys that sign its status list tokens.
    pub keys: Vec<Key>,
}

/// An entry of `verifier_releases` (profile section 6.7).
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct VerifierRelease {
    /// The version of the release.
    pub version: String,
    /// The SHA-256 of each artifact of the release by name.
    pub artifact_hashes: BTreeMap<String, Digest>,
    /// The keys that sign `RELEASE.json`; empty if the entry names none.
    pub keys: Vec<Key>,
}

/// An entry of `deciders`: the keys an operator signs `decision` with (profile sections 2.5.8 and 3.2 step 4b).
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct Decider {
    /// The `operator_id` of `sig_policy.decision_signer` that these keys belong to.
    pub operator_id: String,
    /// The keys it signs decisions with.
    pub keys: Vec<Key>,
}

/// An entry of `cosigners`: the keys of a party that co-signs a receipt in `signatures[]` in one role (profile section
/// 2.5.8).
///
/// A cosigner key is listed here and nowhere else: the key of a decider or of an issuer never satisfies a cosigner.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct CosignerEntry {
    /// The identifier of the cosigning party.
    pub id: String,
    /// The role its keys co-sign in, which `sig_policy.cosigners[].role` names.
    pub role: CosignerRole,
    /// The keys it co-signs with.
    pub keys: Vec<Key>,
}

/// The payload of a trust bundle, every member of profile section 3.3.2.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct BundleClaims {
    /// The minor version of `profile`; the major version is always 1.
    pub profile_minor: u32,
    /// The bundle version, which only grows.
    pub version: u64,
    /// When the bundle was issued, in NumericDate seconds.
    pub iat: u64,
    /// When the bundle expires, in NumericDate seconds, after `iat` and at most [`MAX_LIFETIME`] after it.
    pub exp: u64,
    /// The keys that sign this bundle and the next, with at least one of each required algorithm.
    pub root_keys: Vec<RootKey>,
    /// The receipt issuers and their keys.
    pub issuers: Vec<Issuer>,
    /// The transparency logs and their keys.
    pub logs: Vec<Log>,
    /// The witnesses and their keys.
    pub witnesses: Vec<Witness>,
    /// How many of which witnesses make a checkpoint witnessed.
    pub witness_policy: WitnessPolicy,
    /// The attestor keys with their measurements.
    pub attestors: Vec<AttestorKey>,
    /// The issuers of status list tokens and their keys.
    pub status_list_issuers: Vec<StatusListIssuer>,
    /// The releases of the verifier.
    pub verifier_releases: Vec<VerifierRelease>,
    /// The operators that sign decisions and their keys; empty if the bundle has no `deciders` member.
    pub deciders: Vec<Decider>,
    /// The parties that co-sign receipts and their keys; empty if the bundle has no `cosigners` member.
    pub cosigners: Vec<CosignerEntry>,
    /// The members of the payload that this crate does not know, kept as written.
    pub unknown: BTreeMap<String, Value>,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Site {
    Root,
    Issuer,
    Log,
    Witness,
    Attestor,
    Status,
    Release,
    Decider,
    Cosigner,
}

struct Seen {
    site: Site,
    log_key: Option<Key>,
    shared: bool,
}

struct State {
    minor: u32,
    seen: BTreeMap<String, Seen>,
}

impl State {
    /// Records that `kid` is listed at `site`.
    ///
    /// A kid appears once in the bundle, with one exception: the key that signs the checkpoints of a log also signs
    /// status lists (profile section 3.1.3), so the entry of a status list issuer may repeat the entry of a log key
    /// exactly, once.
    fn claim(
        &mut self,
        kid: &str,
        site: Site,
        key: Option<&Key>,
        at: &str,
    ) -> Result<(), BundleError> {
        let Some(seen) = self.seen.get_mut(kid) else {
            self.seen.insert(
                kid.into(),
                Seen {
                    site,
                    log_key: key.filter(|_| site == Site::Log).cloned(),
                    shared: false,
                },
            );
            return Ok(());
        };
        if site == Site::Status
            && seen.site == Site::Log
            && !seen.shared
            && key.is_some()
            && seen.log_key.as_ref() == key
        {
            seen.shared = true;
            return Ok(());
        }
        schema(
            &format!("{at}/kid"),
            "the kid is already listed in the bundle",
        )
    }
}

impl BundleClaims {
    /// Reads the payload of a trust bundle.
    ///
    /// `payload` must be the exact JCS serialization of the claims. Members the profile does not define are kept in
    /// [`BundleClaims::unknown`] and otherwise ignored; so are the algorithms and attestor roles that a minor version
    /// above 0 adds, which are kept as [`Extensible::Other`]. In minor version 0 such a name is an error. A root key is
    /// always ES256 or ML-DSA-65. Names are unique within their list, a `kid` appears once in the whole bundle (except that
    /// the entry of a log key may be repeated exactly, once, as a status list issuer key, which section 3.1.3 allows), and
    /// `exp` is after `iat` and at most [`MAX_LIFETIME`] after it. Every member of section 3.3.2 is required except
    /// `deciders` and `cosigners`; a list may be empty, except `root_keys`, which holds a key of each algorithm that signs a bundle.
    ///
    /// # Errors
    ///
    /// The first violation in reading order:
    ///
    /// - [`Code::Parse`] or [`Code::Canon`] if the bytes are not strict JSON or not its canonical form.
    /// - [`Code::ProfileUnsupported`] if `profile` is not `glemo-trust-bundle/1.N`.
    /// - [`Code::AlgNotAllowed`] for a root key `alg` other than ES256 and ML-DSA-65, or for another key `alg` outside
    ///   the closed list of profile section 3.1.2 when the profile minor version is 0.
    /// - [`Code::EnumUnknown`] for an attestor `role` that the profile does not define, when the profile minor version
    ///   is 0.
    /// - [`Code::Schema`] for any other violation of the rules above, with the JSON Pointer of the member.
    ///
    /// The one exception to reading order is an overlap of `status_list_issuers` prefixes, checked once every entry of
    /// that list has been read and before the members that follow it: among overlapping neighbours in byte order, each
    /// pair is named by its entry of the higher index, and the lowest of those is reported.
    pub fn parse(payload: &[u8]) -> Result<Self, BundleError> {
        let value = match jcs::parse_canonical(payload) {
            Ok(value) => value,
            Err(error) => return fail(error.code(), "", FormatError::message(error)),
        };
        let Value::Object(members) = &value else {
            return schema("", "the payload must be an object");
        };
        let profile_minor = profile(members)?;
        let version = uint(required(members, "version", "")?, "/version")?;
        let iat = uint(required(members, "iat", "")?, "/iat")?;
        let exp = uint(required(members, "exp", "")?, "/exp")?;
        if exp <= iat || exp - iat > MAX_LIFETIME {
            return schema("/exp", "exp must be after iat and at most 90 days after it");
        }
        let mut state = State {
            minor: profile_minor,
            seen: BTreeMap::new(),
        };
        let root_keys = root_keys(required(members, "root_keys", "")?, &mut state)?;
        let issuers = list(
            required(members, "issuers", "")?,
            "/issuers",
            |value, at, names| {
                let members = object(value, at)?;
                let iss = issuer_url(required(members, "iss", at)?, &format!("{at}/iss"))?;
                unique(names, &iss, &format!("{at}/iss"))?;
                let keys = key_list(
                    required(members, "keys", at)?,
                    &format!("{at}/keys"),
                    Site::Issuer,
                    true,
                    &mut state,
                )?;
                Ok(Issuer { iss, keys })
            },
        )?;
        let logs = list(
            required(members, "logs", "")?,
            "/logs",
            |value, at, names| {
                let members = object(value, at)?;
                let log_id = label(required(members, "log_id", at)?, &format!("{at}/log_id"))?;
                unique(names, &log_id, &format!("{at}/log_id"))?;
                let origin = label(required(members, "origin", at)?, &format!("{at}/origin"))?;
                let keys = key_list(
                    required(members, "keys", at)?,
                    &format!("{at}/keys"),
                    Site::Log,
                    false,
                    &mut state,
                )?;
                let max_merge_delay = positive(
                    required(members, "max_merge_delay", at)?,
                    &format!("{at}/max_merge_delay"),
                )?;
                let checkpoint_interval = positive(
                    required(members, "checkpoint_interval", at)?,
                    &format!("{at}/checkpoint_interval"),
                )?;
                Ok(Log {
                    log_id,
                    origin,
                    keys,
                    max_merge_delay,
                    checkpoint_interval,
                })
            },
        )?;
        let witnesses = list(
            required(members, "witnesses", "")?,
            "/witnesses",
            |value, at, names| {
                let members = object(value, at)?;
                let id = label(required(members, "id", at)?, &format!("{at}/id"))?;
                unique(names, &id, &format!("{at}/id"))?;
                let keys = key_list(
                    required(members, "keys", at)?,
                    &format!("{at}/keys"),
                    Site::Witness,
                    false,
                    &mut state,
                )?;
                Ok(Witness { id, keys })
            },
        )?;
        let witness_policy = witness_policy(required(members, "witness_policy", "")?, &witnesses)?;
        let attestors = attestors(required(members, "attestors", "")?, &mut state)?;
        let status_list_issuers = list(
            required(members, "status_list_issuers", "")?,
            "/status_list_issuers",
            |value, at, names| {
                let members = object(value, at)?;
                let iss = issuer_url(required(members, "iss", at)?, &format!("{at}/iss"))?;
                unique(names, &iss, &format!("{at}/iss"))?;
                let uri_prefix = text(
                    required(members, "uri_prefix", at)?,
                    &format!("{at}/uri_prefix"),
                )?;
                let prefix_at = format!("{at}/uri_prefix");
                if !is_https_uri(uri_prefix) {
                    return schema(&prefix_at, "must be an https URI");
                }
                if uri_prefix.contains(['?', '#']) {
                    return schema(&prefix_at, "must have no query and no fragment");
                }
                if let Some(detail) = spelling(uri_prefix) {
                    return schema(&prefix_at, detail);
                }
                if !uri_prefix.ends_with('/') {
                    return schema(
                        &prefix_at,
                        "must end in a slash, so that it names whole path segments",
                    );
                }
                let keys = key_list(
                    required(members, "keys", at)?,
                    &format!("{at}/keys"),
                    Site::Status,
                    false,
                    &mut state,
                )?;
                Ok(StatusListIssuer {
                    iss,
                    uri_prefix: uri_prefix.into(),
                    keys,
                })
            },
        )?;
        if let Some(index) = overlapping(&status_list_issuers) {
            return schema(
                &format!("/status_list_issuers/{index}/uri_prefix"),
                "overlaps the uri_prefix of another status_list_issuers entry: one is a prefix of the other or they are equal",
            );
        }
        let verifier_releases = list(
            required(members, "verifier_releases", "")?,
            "/verifier_releases",
            |value, at, names| {
                let members = object(value, at)?;
                let version = label(required(members, "version", at)?, &format!("{at}/version"))?;
                unique(names, &version, &format!("{at}/version"))?;
                let artifact_hashes = artifact_hashes(
                    required(members, "artifact_hashes", at)?,
                    &format!("{at}/artifact_hashes"),
                )?;
                let keys = match members.get("keys") {
                    None => Vec::new(),
                    Some(keys) => key_list(
                        keys,
                        &format!("{at}/keys"),
                        Site::Release,
                        false,
                        &mut state,
                    )?,
                };
                Ok(VerifierRelease {
                    version,
                    artifact_hashes,
                    keys,
                })
            },
        )?;
        let deciders = list(
            members.get("deciders").unwrap_or(&Value::Array(Vec::new())),
            "/deciders",
            |value, at, names| {
                let members = object(value, at)?;
                let operator_id = label(
                    required(members, "operator_id", at)?,
                    &format!("{at}/operator_id"),
                )?;
                unique(names, &operator_id, &format!("{at}/operator_id"))?;
                let keys = key_list(
                    required(members, "keys", at)?,
                    &format!("{at}/keys"),
                    Site::Decider,
                    false,
                    &mut state,
                )?;
                Ok(Decider { operator_id, keys })
            },
        )?;
        let cosigners = list(
            members
                .get("cosigners")
                .unwrap_or(&Value::Array(Vec::new())),
            "/cosigners",
            |value, at, names| {
                let members = object(value, at)?;
                let id = label(required(members, "id", at)?, &format!("{at}/id"))?;
                unique(names, &id, &format!("{at}/id"))?;
                let role = match required(members, "role", at)? {
                    Value::String(role) => match CosignerRole::from_text(role) {
                        Some(role) => role,
                        None => {
                            return fail(
                                Code::EnumUnknown,
                                &format!("{at}/role"),
                                "not a cosigner role of the profile",
                            );
                        }
                    },
                    _ => return schema(&format!("{at}/role"), "must be a string"),
                };
                let keys = key_list(
                    required(members, "keys", at)?,
                    &format!("{at}/keys"),
                    Site::Cosigner,
                    false,
                    &mut state,
                )?;
                Ok(CosignerEntry { id, role, keys })
            },
        )?;
        Ok(Self {
            profile_minor,
            version,
            iat,
            exp,
            root_keys,
            issuers,
            logs,
            witnesses,
            witness_policy,
            attestors,
            status_list_issuers,
            verifier_releases,
            deciders,
            cosigners,
            unknown: members
                .iter()
                .filter(|(name, _)| !UNDERSTOOD.contains(&name.as_str()))
                .map(|(name, value)| (name.clone(), value.clone()))
                .collect(),
        })
    }
}

fn profile(members: &Members) -> Result<u32, BundleError> {
    let Value::String(text) = required(members, "profile", "")? else {
        return schema("/profile", "must be a string");
    };
    let version = text
        .strip_prefix(PROFILE_PREFIX)
        .and_then(|rest| rest.split_once('.'))
        .filter(|(major, minor)| is_version_part(major) && is_version_part(minor));
    match version {
        Some(("1", minor)) => match minor.parse() {
            Ok(minor) => Ok(minor),
            Err(_) => fail(
                Code::ProfileUnsupported,
                "/profile",
                "the minor version is too large",
            ),
        },
        _ => fail(
            Code::ProfileUnsupported,
            "/profile",
            "not glemo-trust-bundle/1.N",
        ),
    }
}

fn required<'v>(members: &'v Members, name: &str, at: &str) -> Result<&'v Value, BundleError> {
    match members.get(name) {
        Some(value) => Ok(value),
        None => schema(&format!("{at}/{name}"), "the member is required"),
    }
}

fn object<'v>(value: &'v Value, at: &str) -> Result<&'v Members, BundleError> {
    match value {
        Value::Object(members) => Ok(members),
        _ => schema(at, "must be an object"),
    }
}

fn array<'v>(value: &'v Value, at: &str) -> Result<&'v [Value], BundleError> {
    match value {
        Value::Array(items) => Ok(items),
        _ => schema(at, "must be an array"),
    }
}

fn text<'v>(value: &'v Value, at: &str) -> Result<&'v str, BundleError> {
    match value {
        Value::String(text) => Ok(text),
        _ => schema(at, "must be a string"),
    }
}

fn label(value: &Value, at: &str) -> Result<String, BundleError> {
    let text = text(value, at)?;
    if text.is_empty() || text.len() > MAX_LABEL_BYTES || text.chars().any(char::is_control) {
        return schema(at, "must be 1 to 256 bytes without control characters");
    }
    Ok(text.into())
}

fn issuer_url(value: &Value, at: &str) -> Result<String, BundleError> {
    let text = text(value, at)?;
    if is_https_issuer(text) {
        Ok(text.into())
    } else {
        schema(
            at,
            "must be an https URL without query, fragment or trailing slash",
        )
    }
}

fn uint(value: &Value, at: &str) -> Result<u64, BundleError> {
    match value {
        Value::Int(number) => match u64::try_from(number.get()) {
            Ok(number) => Ok(number),
            Err(_) => schema(at, "must not be negative"),
        },
        _ => schema(at, "must be an integer"),
    }
}

fn positive(value: &Value, at: &str) -> Result<u64, BundleError> {
    match uint(value, at)? {
        0 => schema(at, "must be positive"),
        number => Ok(number),
    }
}

fn digest(value: &Value, at: &str) -> Result<Digest, BundleError> {
    match Digest::from_base64url(text(value, at)?) {
        Ok(digest) => Ok(digest),
        Err(_) => schema(at, "must be 32 bytes in canonical unpadded base64url"),
    }
}

fn unique(names: &mut BTreeSet<String>, name: &str, at: &str) -> Result<(), BundleError> {
    if names.insert(name.into()) {
        Ok(())
    } else {
        schema(at, "must be unique in its list")
    }
}

/// Why a `uri_prefix` that is an https URI is not in its one canonical spelling, if it is not.
///
/// Two spellings of one resource must not both be accepted, or two entries could name the same lists with prefixes
/// that never overlap as strings: no percent-encoded octet, a host whose last label does not begin with a digit (URL
/// parsers read such a host as an IPv4 address, which has many spellings), no empty, `.` or `..` path segment, and a
/// port that is neither the default 443 nor written with a leading zero.
fn spelling(prefix: &str) -> Option<&'static str> {
    if prefix.contains('%') {
        return Some("must not contain a percent-encoded octet");
    }
    let rest = prefix.strip_prefix("https://").unwrap_or(prefix);
    let (authority, path) = rest.split_once('/').unwrap_or((rest, ""));
    let host = authority
        .rsplit_once(':')
        .map_or(authority, |(host, _)| host);
    if host
        .rsplit('.')
        .next()
        .is_some_and(|label| label.starts_with(|first: char| first.is_ascii_digit()))
    {
        return Some("must name a host by a DNS name, not by an address");
    }
    if authority
        .rsplit_once(':')
        .is_some_and(|(_, port)| port == "443" || port.starts_with('0'))
    {
        return Some("must not give the default port 443 or a port with a leading zero");
    }
    let mut segments = path.split('/');
    segments.next_back();
    if segments.any(|segment| matches!(segment, "" | "." | "..")) {
        return Some("must not have an empty, \".\" or \"..\" path segment");
    }
    None
}

/// The entry to report when the `uri_prefix` of one entry is a prefix of, or equal to, that of another.
///
/// The prefixes are sorted bytewise: if one is a prefix of another, the next in that order starts with it too, so
/// comparing neighbours finds every overlap that exists. Of the overlapping neighbours, each pair is named by its
/// entry of the higher index, and the lowest of those is reported.
fn overlapping(entries: &[StatusListIssuer]) -> Option<usize> {
    let mut order: Vec<usize> = (0..entries.len()).collect();
    order.sort_by(|a, b| entries[*a].uri_prefix.cmp(&entries[*b].uri_prefix));
    order
        .windows(2)
        .filter(|pair| {
            entries[pair[1]]
                .uri_prefix
                .starts_with(entries[pair[0]].uri_prefix.as_str())
        })
        .map(|pair| pair[0].max(pair[1]))
        .min()
}

fn list<T>(
    value: &Value,
    at: &str,
    mut entry: impl FnMut(&Value, &str, &mut BTreeSet<String>) -> Result<T, BundleError>,
) -> Result<Vec<T>, BundleError> {
    let mut names = BTreeSet::new();
    array(value, at)?
        .iter()
        .enumerate()
        .map(|(index, value)| entry(value, &format!("{at}/{index}"), &mut names))
        .collect()
}

fn kid(value: &Value, at: &str) -> Result<String, BundleError> {
    let text = text(value, at)?;
    match Digest::from_base64url(text) {
        Ok(_) => Ok(text.into()),
        Err(_) => schema(
            at,
            "must be a 32-byte thumbprint in canonical unpadded base64url",
        ),
    }
}

fn root_alg(value: &Value, at: &str) -> Result<Alg, BundleError> {
    match text(value, at)?.parse() {
        Ok(alg @ (Alg::Es256 | Alg::MlDsa65)) => Ok(alg),
        _ => fail(Code::AlgNotAllowed, at, "a root key is ES256 or ML-DSA-65"),
    }
}

fn key_alg(value: &Value, at: &str, minor: u32) -> Result<Extensible<Alg>, BundleError> {
    let name = text(value, at)?;
    match name.parse() {
        Ok(alg) => Ok(Extensible::Known(alg)),
        Err(_) if minor > 0 && !name.is_empty() => Ok(Extensible::Other(name.into())),
        Err(_) => fail(Code::AlgNotAllowed, at, "alg is not in the closed list"),
    }
}

fn jwk(value: &Value, at: &str) -> Result<Value, BundleError> {
    object(value, at).map(|_| value.clone())
}

fn root_keys(value: &Value, state: &mut State) -> Result<Vec<RootKey>, BundleError> {
    let keys = array(value, "/root_keys")?
        .iter()
        .enumerate()
        .map(|(index, value)| {
            let at = format!("/root_keys/{index}");
            let members = object(value, &at)?;
            let kid = kid(required(members, "kid", &at)?, &format!("{at}/kid"))?;
            state.claim(&kid, Site::Root, None, &at)?;
            let alg = root_alg(required(members, "alg", &at)?, &format!("{at}/alg"))?;
            let jwk = jwk(required(members, "jwk", &at)?, &format!("{at}/jwk"))?;
            Ok(RootKey { kid, alg, jwk })
        })
        .collect::<Result<Vec<_>, BundleError>>()?;
    let has = |wanted| keys.iter().any(|key| key.alg == wanted);
    if has(Alg::Es256) && has(Alg::MlDsa65) {
        Ok(keys)
    } else {
        schema(
            "/root_keys",
            "must hold a key of each algorithm that signs a bundle",
        )
    }
}

fn key_list(
    value: &Value,
    at: &str,
    site: Site,
    require_leaf: bool,
    state: &mut State,
) -> Result<Vec<Key>, BundleError> {
    array(value, at)?
        .iter()
        .enumerate()
        .map(|(index, value)| {
            let at = format!("{at}/{index}");
            key_members(object(value, &at)?, &at, site, require_leaf, state)
        })
        .collect()
}

fn key_members(
    members: &Members,
    at: &str,
    site: Site,
    require_leaf: bool,
    state: &mut State,
) -> Result<Key, BundleError> {
    let kid = kid(required(members, "kid", at)?, &format!("{at}/kid"))?;
    let alg = key_alg(
        required(members, "alg", at)?,
        &format!("{at}/alg"),
        state.minor,
    )?;
    let jwk = jwk(required(members, "jwk", at)?, &format!("{at}/jwk"))?;
    let nbf = uint(required(members, "nbf", at)?, &format!("{at}/nbf"))?;
    let exp = uint(required(members, "exp", at)?, &format!("{at}/exp"))?;
    if nbf > exp {
        return schema(&format!("{at}/exp"), "must not be earlier than nbf");
    }
    let revoked_at = match members.get("revoked_at") {
        None | Some(Value::Null) => None,
        Some(value) => Some(uint(value, &format!("{at}/revoked_at"))?),
    };
    let leaf_at = format!("{at}/key_leaf_hash");
    let key_leaf_hash = match members.get("key_leaf_hash") {
        Some(value) => Some(digest(value, &leaf_at)?),
        None if require_leaf => return schema(&leaf_at, "the member is required"),
        None => None,
    };
    let key = Key {
        kid,
        alg,
        jwk,
        nbf,
        exp,
        revoked_at,
        key_leaf_hash,
    };
    state.claim(&key.kid, site, Some(&key), at)?;
    Ok(key)
}

fn witness_policy(value: &Value, witnesses: &[Witness]) -> Result<WitnessPolicy, BundleError> {
    let members = object(value, "/witness_policy")?;
    let mut named = BTreeSet::new();
    let of = array(
        required(members, "of", "/witness_policy")?,
        "/witness_policy/of",
    )?
    .iter()
    .enumerate()
    .map(|(index, value)| {
        let at = format!("/witness_policy/of/{index}");
        let id = text(value, &at)?;
        if !witnesses.iter().any(|witness| witness.id == id) {
            return schema(&at, "must be the id of a listed witness");
        }
        unique(&mut named, id, &at)?;
        Ok(id.into())
    })
    .collect::<Result<Vec<String>, BundleError>>()?;
    let at = "/witness_policy/threshold";
    let threshold = uint(required(members, "threshold", "/witness_policy")?, at)?;
    match u32::try_from(threshold) {
        Ok(threshold)
            if threshold >= 1 && usize::try_from(threshold).is_ok_and(|t| t <= of.len()) =>
        {
            Ok(WitnessPolicy { threshold, of })
        }
        _ => schema(
            at,
            "must be at least 1 and at most the number of witnesses named",
        ),
    }
}

fn attestors(value: &Value, state: &mut State) -> Result<Vec<AttestorKey>, BundleError> {
    array(value, "/attestors")?
        .iter()
        .enumerate()
        .map(|(index, value)| {
            let at = format!("/attestors/{index}");
            let members = object(value, &at)?;
            let key = key_members(members, &at, Site::Attestor, false, state)?;
            let role_at = format!("{at}/role");
            let name = text(required(members, "role", &at)?, &role_at)?;
            let role = match AttestorRole::from_text(name) {
                Some(role) => Extensible::Known(role),
                None if state.minor > 0 && !name.is_empty() => Extensible::Other(name.into()),
                None => return fail(Code::EnumUnknown, &role_at, "not a role of the profile"),
            };
            let operator = label(
                required(members, "operator", &at)?,
                &format!("{at}/operator"),
            )?;
            let tee = tee(required(members, "tee", &at)?, &format!("{at}/tee"))?;
            Ok(AttestorKey {
                key,
                role,
                operator,
                tee,
            })
        })
        .collect()
}

fn tee(value: &Value, at: &str) -> Result<Tee, BundleError> {
    let members = object(value, at)?;
    let platform = label(
        required(members, "platform", at)?,
        &format!("{at}/platform"),
    )?;
    let hash_at = format!("{at}/measurement_hash");
    let measurement_hash = match members.get("measurement_hash") {
        Some(value) => Some(digest(value, &hash_at)?),
        None if platform == "none" => None,
        None => {
            return schema(
                &hash_at,
                "the member is required unless the platform is none",
            );
        }
    };
    Ok(Tee {
        platform,
        measurement_hash,
    })
}

fn artifact_hashes(value: &Value, at: &str) -> Result<BTreeMap<String, Digest>, BundleError> {
    let members = object(value, at)?;
    if members.is_empty() {
        return schema(at, "must name at least one artifact");
    }
    members
        .iter()
        .map(|(name, value)| {
            if name.is_empty() {
                return schema(at, "artifact names must not be empty");
            }
            let escaped = name.replace('~', "~0").replace('/', "~1");
            Ok((name.clone(), digest(value, &format!("{at}/{escaped}"))?))
        })
        .collect()
}
