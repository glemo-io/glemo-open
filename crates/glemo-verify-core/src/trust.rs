//! Trust bundles: the root of trust of a verification (profile section 3.3.2).
//!
//! A [`TrustBundle`] is only ever built from bytes that were authenticated. The first one is accepted against a pin
//! the caller supplies ([`TrustBundle::from_anchor`]); every later one is accepted only if the bundle already held
//! signed it ([`TrustBundle::verify_chain`]). Nothing here reads the network or a clock: `now` is an argument.
//!
//! The keys of a bundle are loaded once, when it is accepted: every `kid` is the RFC 7638 thumbprint of its `jwk` and
//! every `alg` is the algorithm of its `jwk`, so a lookup returns a [`PublicKey`] that is ready to verify with. A key
//! of an algorithm this verifier does not implement, `EdDSA` or one that a later minor version adds, is listed without
//! being loaded, and only what depends on that key fails.

use crate::sig::{
    Es256, MlDsa65, PublicKey, SigError, SignatureBackend, check_declared, is_ed25519_point,
    thumbprint,
};
use alloc::collections::{BTreeMap, BTreeSet};
use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;
use glemo_formats::claims::{CosignerRole, DEFAULT_MAX_SKEW};
use glemo_formats::header::Alg;
use glemo_formats::json::Value;
use glemo_formats::trust_bundle::{
    AttestorKey, BundleClaims, BundleEnvelope, BundleError, Key, RootKey,
};
use glemo_formats::{Code, base64url};
use sha2::{Digest, Sha256};

/// Why a trust bundle was not accepted.
///
/// Every rejection is a trust error and a verifier reports it with exit code 4 (profile section 6.4).
pub type TrustError = BundleError;

/// A trust bundle whose signatures, keys and structure have been checked.
#[derive(Clone, Debug)]
pub struct TrustBundle {
    claims: BundleClaims,
    keys: BTreeMap<String, PublicKey>,
    payload_hash: [u8; 32],
    warnings: Vec<Code>,
}

/// A key the bundle lists, with the entry that lists it.
///
/// The entry carries the validity of the key (`nbf`, `exp`, `revoked_at`); a lookup does not apply it, because the
/// time that matters is the `iat` of the artifact the key signed, not the clock of the verifier. A key of an algorithm
/// this verifier does not implement is listed but not loaded: [`key`](Self::key) fails for it and only what depends on
/// that key is affected.
#[derive(Debug)]
pub struct Trusted<'a, E> {
    /// The entry of the bundle that lists the key.
    pub entry: &'a E,
    key: Option<&'a PublicKey>,
}

impl<'a, E> Trusted<'a, E> {
    /// The public key, ready to verify with.
    ///
    /// # Errors
    ///
    /// [`SigError::KeyUnsupported`], which is [`Code::KeyUnknown`], if the algorithm of the key is one this verifier
    /// does not implement.
    pub fn key(&self) -> Result<&'a PublicKey, SigError> {
        self.key.ok_or(SigError::KeyUnsupported)
    }
}

impl<E> Clone for Trusted<'_, E> {
    fn clone(&self) -> Self {
        *self
    }
}

impl<E> Copy for Trusted<'_, E> {}

impl TrustBundle {
    /// Accepts the first bundle, the one every later bundle chains from, against a pin.
    ///
    /// `pin` is the SHA-256 of the payload of the bundle, the `object_hash` of the `key:bundle` leaf that registered it
    /// in the log (profile section 3.3.2) and the hash a release of the verifier carries for its embedded bundle
    /// (section 6.7). The caller obtains it from a source it already trusts: a release signed under section 6.7, a
    /// configuration it wrote or a log entry it verified. Bytes that arrive without such a pin are never accepted, so
    /// there is no trust on first use from an unauthenticated source.
    ///
    /// Besides matching the pin, the bundle must be well-formed and carry a valid ES256 and a valid ML-DSA-65
    /// signature by keys in its own `root_keys`, as profile section 3.3.2 says those keys sign "this bundle and the
    /// next". Signatures by other keys, such as the previous generation's on a bundle that rotates the root keys, are
    /// ignored here.
    ///
    /// The clock is not applied: a bundle that has expired still authenticates its successor by its root keys. Call
    /// [`check_clock`](Self::check_clock) before relying on the bundle for anything else.
    ///
    /// # Errors
    ///
    /// - [`Code::KeyUnknown`] if the payload does not hash to `pin`, or if a signature is by a key that is not a root
    ///   key of the bundle.
    /// - The errors of [`BundleEnvelope::parse`] and [`BundleClaims::parse`].
    /// - [`Code::KeyUnknown`] or [`Code::AlgMismatch`] for a key whose `jwk` cannot be loaded, whose `kid` is not its
    ///   thumbprint or whose `alg` is not its own.
    /// - The signature errors of [`verify_chain`](Self::verify_chain).
    pub fn from_anchor(bytes: &[u8], pin: &[u8; 32]) -> Result<Self, TrustError> {
        let envelope = BundleEnvelope::parse(bytes)?;
        let hash: [u8; 32] = Sha256::digest(envelope.payload()).into();
        if hash != *pin {
            return Err(TrustError::new(
                Code::KeyUnknown,
                "/payload",
                "the payload is not the pinned bundle",
            ));
        }
        let bundle = Self::read(&envelope, hash)?;
        verify_roots(&envelope, &[&bundle], false)?;
        Ok(bundle)
    }

    /// Accepts `candidate` as the successor of the bundle `current` already held.
    ///
    /// The candidate is accepted if and only if:
    ///
    /// 1. it is a well-formed bundle in which every key of ES256 or ML-DSA-65 loads; a key of another algorithm is
    ///    listed but not loaded (see [`Trusted::key`]);
    /// 2. its `version` is strictly greater than that of `current`;
    /// 3. it has been issued: `iat` is at most [`DEFAULT_MAX_SKEW`] seconds after `now`;
    /// 4. it has not expired: `now` is before `exp`. In historical mode (`historical`, profile section 3.6) an expired
    ///    candidate is accepted and [`warnings`](Self::warnings) holds [`Code::BundleExpired`] instead;
    /// 5. at least one ES256 and one ML-DSA-65 signature are by keys listed in the `root_keys` of `current`; and, if
    ///    the `root_keys` of the candidate are not those of `current`, the same holds for the `root_keys` of the
    ///    candidate (TUF section 5.3.4). A rotation carries the signatures of both sets, or of keys that both sets
    ///    list. Every signature must verify and be by a distinct key of one of the two sets; a signature by any other
    ///    key is an error, and no signature counts for an algorithm other than the one its header names.
    ///
    /// `exp` is at most 90 days after `iat` whatever the mode. The expiry of `current` is not consulted: a held bundle
    /// authenticates its successor by its root keys, which is how a verifier whose bundle has lapsed recovers.
    ///
    /// The checks are ordered so that no signature is verified for a candidate that is malformed, stale or expired.
    ///
    /// # Errors
    ///
    /// - [`Code::KeyUnknown`] if `current` is `None`: with no bundle held there is nothing to authenticate against,
    ///   and the first bundle is accepted only through [`from_anchor`](Self::from_anchor).
    /// - The errors of [`BundleEnvelope::parse`] and [`BundleClaims::parse`].
    /// - [`Code::KeyUnknown`] or [`Code::AlgMismatch`] for a key that cannot be loaded, whose `kid` is not its
    ///   thumbprint or whose `alg` is not that of its `jwk`.
    /// - [`Code::Replay`] if the version does not increase.
    /// - [`Code::TimeIatFuture`] or [`Code::TimeExp`] from the clock.
    /// - [`Code::AlgNotAllowed`] for a signature other than ES256 and ML-DSA-65.
    /// - [`Code::KeyUnknown`] for a signature whose `kid` is not a root key of `current` or of the candidate, or if no
    ///   signature is by the root keys of `current`, or of the candidate when they differ; [`Code::SigPolicyUnmet`]
    ///   if one of those sets lacks an ES256 or an ML-DSA-65 signature or a key signs twice; and
    ///   [`Code::AlgMismatch`] if the root key is of another algorithm than the header names.
    /// - [`Code::SigInvalid`] or [`Code::SigHighS`] for a signature that does not verify.
    pub fn verify_chain(
        candidate: &[u8],
        current: Option<&Self>,
        now: u64,
        historical: bool,
    ) -> Result<Self, TrustError> {
        let Some(current) = current else {
            return Err(TrustError::new(
                Code::KeyUnknown,
                "",
                "no bundle is held to authenticate the candidate against",
            ));
        };
        let envelope = BundleEnvelope::parse(candidate)?;
        let hash = Sha256::digest(envelope.payload()).into();
        let mut bundle = Self::read(&envelope, hash)?;
        if bundle.claims.version <= current.claims.version {
            return Err(TrustError::new(
                Code::Replay,
                "/version",
                "the version does not exceed the version held",
            ));
        }
        bundle.warnings.extend(bundle.check_clock(now, historical)?);
        if root_kids(current) == root_kids(&bundle) {
            verify_roots(&envelope, &[current], true)?;
        } else {
            verify_roots(&envelope, &[current, &bundle], true)?;
        }
        Ok(bundle)
    }

    /// Applies the clock rules of profile sections 3.3.2 and 3.6 at `now`.
    ///
    /// Returns [`Code::BundleExpired`] when the bundle has expired and `historical` is set, and `None` when it is
    /// current. [`verify_chain`](Self::verify_chain) has already applied it at the `now` it was given; a bundle from
    /// [`from_anchor`](Self::from_anchor) has not been checked, and any bundle can be checked again at another time.
    ///
    /// # Errors
    ///
    /// - [`Code::TimeIatFuture`] if `iat` is more than [`DEFAULT_MAX_SKEW`] seconds after `now`, in either mode.
    /// - [`Code::TimeExp`] if `now` is at or after `exp` and `historical` is not set.
    pub fn check_clock(&self, now: u64, historical: bool) -> Result<Option<Code>, TrustError> {
        if self.claims.iat > now.saturating_add(DEFAULT_MAX_SKEW) {
            return Err(TrustError::new(
                Code::TimeIatFuture,
                "/iat",
                "the bundle was issued in the future",
            ));
        }
        if now < self.claims.exp {
            Ok(None)
        } else if historical {
            Ok(Some(Code::BundleExpired))
        } else {
            Err(TrustError::new(
                Code::TimeExp,
                "/exp",
                "the bundle has expired",
            ))
        }
    }

    /// The payload of the bundle.
    #[must_use]
    pub const fn claims(&self) -> &BundleClaims {
        &self.claims
    }

    /// The version of the bundle.
    #[must_use]
    pub const fn version(&self) -> u64 {
        self.claims.version
    }

    /// When the bundle was issued, in NumericDate seconds.
    #[must_use]
    pub const fn iat(&self) -> u64 {
        self.claims.iat
    }

    /// When the bundle expires, in NumericDate seconds.
    #[must_use]
    pub const fn exp(&self) -> u64 {
        self.claims.exp
    }

    /// The SHA-256 of the payload, which is both the pin of the bundle and the `object_hash` of its `key:bundle` leaf.
    #[must_use]
    pub const fn payload_hash(&self) -> [u8; 32] {
        self.payload_hash
    }

    /// The warnings raised when the bundle was accepted: [`Code::BundleExpired`] for a bundle accepted in historical
    /// mode after its `exp`.
    #[must_use]
    pub fn warnings(&self) -> &[Code] {
        &self.warnings
    }

    /// The root key `kid`, which signs bundles and nothing else.
    #[must_use]
    pub fn root_key(&self, kid: &str) -> Option<Trusted<'_, RootKey>> {
        let entry = self.claims.root_keys.iter().find(|key| key.kid == kid)?;
        Some(Trusted {
            entry,
            key: self.keys.get(kid),
        })
    }

    /// The key `kid` of the issuer `iss`, which signs receipts (profile section 3.2 step 5).
    #[must_use]
    pub fn issuer_key(&self, iss: &str, kid: &str) -> Option<Trusted<'_, Key>> {
        let issuer = self
            .claims
            .issuers
            .iter()
            .find(|issuer| issuer.iss == iss)?;
        self.timed(&issuer.keys, kid)
    }

    /// The key `kid` of the log `log_id`, which signs its checkpoints and inclusion receipts.
    #[must_use]
    pub fn log_key(&self, log_id: &str, kid: &str) -> Option<Trusted<'_, Key>> {
        let log = self.claims.logs.iter().find(|log| log.log_id == log_id)?;
        self.timed(&log.keys, kid)
    }

    /// The key `kid` of the witness `id`, which co-signs checkpoints.
    #[must_use]
    pub fn witness_key(&self, id: &str, kid: &str) -> Option<Trusted<'_, Key>> {
        let witness = self
            .claims
            .witnesses
            .iter()
            .find(|witness| witness.id == id)?;
        self.timed(&witness.keys, kid)
    }

    /// The key `kid` of the status list issuer that covers the status list `uri`, which signs the status list token
    /// whose `sub` is `uri` (profile section 5.5).
    ///
    /// A status list token has no `iss`. The entry that covers it is the one whose `uri_prefix` is, as a string, the
    /// beginning of its `sub`, and the key is looked up in that entry only: a bundle is not accepted when one prefix is
    /// a prefix of, or equal to, another, so at most one entry covers a `uri`. Were two to cover it, the lookup answers
    /// `None` for both rather than merge their keys. A key of an issuer of receipts, of a log, of a witness or of any
    /// other entry, or of a status list issuer that does not cover `uri`, is not found.
    #[must_use]
    pub fn status_key(&self, uri: &str, kid: &str) -> Option<Trusted<'_, Key>> {
        let mut covering = self
            .claims
            .status_list_issuers
            .iter()
            .filter(|issuer| uri.starts_with(issuer.uri_prefix.as_str()));
        let issuer = covering.next()?;
        if covering.next().is_some() {
            return None;
        }
        self.timed(&issuer.keys, kid)
    }

    /// The key `kid` of the status list issuer `iss`, which signs status list tokens.
    #[must_use]
    pub fn status_list_key(&self, iss: &str, kid: &str) -> Option<Trusted<'_, Key>> {
        let issuer = self
            .claims
            .status_list_issuers
            .iter()
            .find(|issuer| issuer.iss == iss)?;
        self.timed(&issuer.keys, kid)
    }

    /// The key `kid` that signs the release `version` of the verifier.
    #[must_use]
    pub fn release_key(&self, version: &str, kid: &str) -> Option<Trusted<'_, Key>> {
        let release = self
            .claims
            .verifier_releases
            .iter()
            .find(|release| release.version == version)?;
        self.timed(&release.keys, kid)
    }

    /// The key `kid` of the operator `operator_id`, which signs the `decision` of a receipt (profile section 3.2 step 4b).
    #[must_use]
    pub fn decider_key(&self, operator_id: &str, kid: &str) -> Option<Trusted<'_, Key>> {
        let decider = self
            .claims
            .deciders
            .iter()
            .find(|decider| decider.operator_id == operator_id)?;
        self.timed(&decider.keys, kid)
    }

    /// The key `kid` of a party that co-signs receipts in `role` (profile section 2.5.8).
    ///
    /// Only the `cosigners` of the bundle are searched: a key of an issuer, a decider or any other registry never
    /// satisfies a cosigner, and a key listed under another role does not either.
    #[must_use]
    pub fn cosigner_key(&self, role: CosignerRole, kid: &str) -> Option<Trusted<'_, Key>> {
        self.claims
            .cosigners
            .iter()
            .filter(|cosigner| cosigner.role == role)
            .find_map(|cosigner| self.timed(&cosigner.keys, kid))
    }

    /// The attestor key `kid` with its role, operator and registered measurements (profile section 3.2 step 12).
    #[must_use]
    pub fn attestor_key(&self, kid: &str) -> Option<Trusted<'_, AttestorKey>> {
        let entry = self
            .claims
            .attestors
            .iter()
            .find(|attestor| attestor.key.kid == kid)?;
        Some(Trusted {
            entry,
            key: self.keys.get(kid),
        })
    }

    fn timed<'a>(&'a self, keys: &'a [Key], kid: &str) -> Option<Trusted<'a, Key>> {
        let entry = keys.iter().find(|key| key.kid == kid)?;
        Some(Trusted {
            entry,
            key: self.keys.get(kid),
        })
    }

    fn read(envelope: &BundleEnvelope, payload_hash: [u8; 32]) -> Result<Self, TrustError> {
        let claims = BundleClaims::parse(envelope.payload())?;
        let keys = load_keys(&claims)?;
        Ok(Self {
            claims,
            keys,
            payload_hash,
            warnings: Vec::new(),
        })
    }
}

fn root_kids(bundle: &TrustBundle) -> BTreeSet<&str> {
    bundle
        .claims
        .root_keys
        .iter()
        .map(|key| key.kid.as_str())
        .collect()
}

/// Checks the signatures of a bundle against one or two sets of root keys.
///
/// Each set that is given must have signed: at least one valid ES256 and one valid ML-DSA-65 signature are by its keys.
/// Every signature is verified and each is by a distinct key. Any number of signatures beyond the ones each set needs
/// is allowed, so long as each is by a distinct key of either set. With `strict`, a signature by a key of none of the
/// sets is an error; without it such a signature is ignored.
fn verify_roots(
    envelope: &BundleEnvelope,
    sets: &[&TrustBundle],
    strict: bool,
) -> Result<(), TrustError> {
    let signatures = envelope.signatures();
    for (index, signature) in signatures.iter().enumerate() {
        if !matches!(signature.alg(), Alg::Es256 | Alg::MlDsa65) {
            return Err(TrustError::new(
                Code::AlgNotAllowed,
                format!("/signatures/{index}"),
                "only ES256 and ML-DSA-65 sign a trust bundle",
            ));
        }
    }
    let mut resolved = Vec::with_capacity(signatures.len());
    let mut kids = BTreeSet::new();
    for (index, signature) in signatures.iter().enumerate() {
        let at = format!("/signatures/{index}");
        let Some(root) = sets.iter().find_map(|set| set.root_key(signature.kid())) else {
            if strict {
                return Err(TrustError::new(
                    Code::KeyUnknown,
                    at,
                    "the kid is not a root key of the bundle held or of the candidate",
                ));
            }
            continue;
        };
        if root.entry.alg != signature.alg() {
            return Err(TrustError::new(
                Code::AlgMismatch,
                at,
                "the root key is not of the algorithm the header names",
            ));
        }
        if !kids.insert(signature.kid()) {
            return Err(TrustError::new(
                Code::SigPolicyUnmet,
                at,
                "a root key signs once",
            ));
        }
        let key = root.key().map_err(|error| {
            TrustError::new(error.code(), at.clone(), "the root key is not loaded")
        })?;
        let backend: &dyn SignatureBackend = match signature.alg() {
            Alg::Es256 => &Es256,
            Alg::MlDsa65 => &MlDsa65,
            _ => {
                return Err(TrustError::new(
                    Code::AlgNotAllowed,
                    at,
                    "only ES256 and ML-DSA-65 sign a trust bundle",
                ));
            }
        };
        resolved.push((index, signature, key, backend));
    }
    for set in sets {
        let by_set: Vec<Alg> = resolved
            .iter()
            .filter(|(_, signature, _, _)| set.root_key(signature.kid()).is_some())
            .map(|(_, signature, _, _)| signature.alg())
            .collect();
        if by_set.is_empty() {
            return Err(TrustError::new(
                Code::KeyUnknown,
                "/signatures",
                "no signature is by a root key of the bundle that must sign",
            ));
        }
        if !by_set.contains(&Alg::Es256) || !by_set.contains(&Alg::MlDsa65) {
            return Err(TrustError::new(
                Code::SigPolicyUnmet,
                "/signatures",
                "an ES256 and an ML-DSA-65 signature by its root keys are required",
            ));
        }
    }
    for (index, signature, key, backend) in resolved {
        let at = format!("/signatures/{index}");
        let Some(input) = envelope.signing_input(index) else {
            return Err(TrustError::new(
                Code::Parse,
                at,
                "the signature has no signing input",
            ));
        };
        backend
            .verify(key, &input, signature.signature())
            .map_err(|error| {
                TrustError::new(
                    error.code(),
                    at,
                    "the signature does not verify under the root key",
                )
            })?;
    }
    Ok(())
}

fn load_keys(claims: &BundleClaims) -> Result<BTreeMap<String, PublicKey>, TrustError> {
    let mut keys = BTreeMap::new();
    for (index, root) in claims.root_keys.iter().enumerate() {
        load(
            &format!("/root_keys/{index}"),
            (&root.kid, root.alg, &root.jwk),
            &mut keys,
        )?;
    }
    let mut timed = |list: &str, index: usize, entries: &[Key]| -> Result<(), TrustError> {
        for (position, key) in entries.iter().enumerate() {
            let at = format!("/{list}/{index}/keys/{position}");
            load_entry(&at, key, &mut keys)?;
        }
        Ok(())
    };
    for (index, issuer) in claims.issuers.iter().enumerate() {
        timed("issuers", index, &issuer.keys)?;
    }
    for (index, log) in claims.logs.iter().enumerate() {
        timed("logs", index, &log.keys)?;
    }
    for (index, witness) in claims.witnesses.iter().enumerate() {
        timed("witnesses", index, &witness.keys)?;
    }
    for (index, issuer) in claims.status_list_issuers.iter().enumerate() {
        timed("status_list_issuers", index, &issuer.keys)?;
    }
    for (index, release) in claims.verifier_releases.iter().enumerate() {
        timed("verifier_releases", index, &release.keys)?;
    }
    for (index, decider) in claims.deciders.iter().enumerate() {
        timed("deciders", index, &decider.keys)?;
    }
    for (index, cosigner) in claims.cosigners.iter().enumerate() {
        timed("cosigners", index, &cosigner.keys)?;
    }
    for (index, attestor) in claims.attestors.iter().enumerate() {
        load_entry(&format!("/attestors/{index}"), &attestor.key, &mut keys)?;
    }
    Ok(keys)
}

/// Loads the key of an entry, or checks the entry without loading it.
///
/// An ES256 or ML-DSA-65 key is loaded. An `EdDSA` key has no backend here, but its entry gets the checks of the other
/// keys that need no backend: the members and the point that RFC 8037 and RFC 8032 fix, the thumbprint of RFC 7638 and
/// the `use`, `key_ops` and `kid` rules of a JWK. A verifier that implements the algorithm later accepts the same
/// bundles. An entry of any other algorithm, one that a later minor version adds, is kept as written.
fn load_entry(
    at: &str,
    key: &Key,
    keys: &mut BTreeMap<String, PublicKey>,
) -> Result<(), TrustError> {
    match key.alg.known() {
        Some(alg @ (Alg::Es256 | Alg::MlDsa65)) => load(at, (&key.kid, *alg, &key.jwk), keys),
        Some(Alg::EdDsa) => check_ed25519(at, &key.kid, &key.jwk),
        _ => Ok(()),
    }
}

fn check_ed25519(at: &str, kid: &str, jwk: &Value) -> Result<(), TrustError> {
    let malformed = || {
        TrustError::new(
            Code::KeyUnknown,
            format!("{at}/jwk"),
            "not a public Ed25519 key of RFC 8037",
        )
    };
    let Value::Object(members) = jwk else {
        return Err(malformed());
    };
    let text = |name: &str| match members.get(name) {
        Some(Value::String(text)) => Some(text.as_str()),
        _ => None,
    };
    if members.contains_key("d") || text("kty") != Some("OKP") || text("crv") != Some("Ed25519") {
        return Err(malformed());
    }
    let Some(alg) = text("alg") else {
        return Err(malformed());
    };
    if alg != "EdDSA" {
        return Err(TrustError::new(
            Code::AlgMismatch,
            format!("{at}/alg"),
            "alg is not the algorithm of the jwk",
        ));
    }
    let x = text("x").ok_or_else(malformed)?;
    let point = base64url::decode(x)
        .ok()
        .and_then(|bytes| <[u8; 32]>::try_from(bytes).ok())
        .ok_or_else(malformed)?;
    if !is_ed25519_point(&point) {
        return Err(malformed());
    }
    let canonical = format!(r#"{{"crv":"Ed25519","kty":"OKP","x":"{x}"}}"#);
    let thumbprint: [u8; 32] = Sha256::digest(canonical.as_bytes()).into();
    check_declared(members, &thumbprint).map_err(|error| {
        TrustError::new(
            error.code(),
            format!("{at}/jwk"),
            "the jwk declares a use, key_ops or kid that does not fit a verification key",
        )
    })?;
    if base64url::decode(kid).as_deref() != Ok(thumbprint.as_slice()) {
        return Err(TrustError::new(
            Code::KeyUnknown,
            format!("{at}/kid"),
            "kid is not the RFC 7638 thumbprint of the jwk",
        ));
    }
    Ok(())
}

fn load(
    at: &str,
    (kid, alg, jwk): (&String, Alg, &Value),
    keys: &mut BTreeMap<String, PublicKey>,
) -> Result<(), TrustError> {
    let key = PublicKey::from_jwk(jwk).map_err(|error| {
        TrustError::new(
            error.code(),
            format!("{at}/jwk"),
            "the jwk is not a usable public key",
        )
    })?;
    if key.alg() != alg {
        return Err(TrustError::new(
            Code::AlgMismatch,
            format!("{at}/alg"),
            "alg is not the algorithm of the jwk",
        ));
    }
    if base64url::decode(kid).as_deref() != Ok(thumbprint(&key).as_slice()) {
        return Err(TrustError::new(
            Code::KeyUnknown,
            format!("{at}/kid"),
            "kid is not the RFC 7638 thumbprint of the jwk",
        ));
    }
    keys.entry(kid.clone()).or_insert(key);
    Ok(())
}
