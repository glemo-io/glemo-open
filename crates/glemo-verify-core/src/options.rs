//! What a caller gives the verifier besides the receipt: the options and the optional inputs of profile section 6.3.

use crate::trust::TrustBundle;
use alloc::string::String;
use alloc::vec::Vec;
use glemo_formats::claims::Date;

/// The options of a verification (profile sections 3.2, 3.5 and 3.6).
///
/// The core has no clock: [`now`](Self::now) is always the caller's.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct VerifyOptions {
    /// The time of the verification in Unix seconds.
    pub now: u64,
    /// The clock skew in seconds that the time checks and the revocation check tolerate; 300 by default.
    pub max_skew: u32,
    /// Historical mode (section 3.6): an expired receipt or bundle is a warning instead of a failure.
    pub historical: bool,
    /// Whether the result is `indeterminate` when no inclusion receipt establishes that the receipt is in the log.
    pub require_inclusion: bool,
    /// Whether the result is `indeterminate` when no witnessed checkpoint is available.
    pub require_witnessed: bool,
    /// Whether the result is `indeterminate` when no status list establishes the state of the receipt.
    pub require_status: bool,
    /// The age in seconds beyond which a status list is stale, in place of its own `ttl`; a list that is not stale at
    /// exactly that age is stale one second later.
    pub status_max_age: Option<u64>,
    /// Whether a suspended receipt is accepted.
    pub accept_suspended: bool,
    /// Whether a key revoked after `iat` is fatal without a log entry that orders the receipt first (section 3.5).
    pub strict_revocation: bool,
    /// Whether the verifier is the `aud` of the receipt, which excuses a missing key-binding JWT (step 9).
    pub i_am_audience: bool,
    /// A date from which the verifier requires a post-quantum signature; the earlier of this and the receipt's own
    /// `min_pq_from` applies.
    pub min_pq_from_override: Option<Date>,
    /// The audience a key-binding JWT must name.
    pub expected_aud: Option<String>,
    /// The nonce a key-binding JWT must carry.
    pub expected_nonce: Option<String>,
}

impl VerifyOptions {
    /// The default options at `now`: operational mode, a skew of 300 seconds and nothing required.
    #[must_use]
    pub const fn new(now: u64) -> Self {
        Self {
            now,
            max_skew: 300,
            historical: false,
            require_inclusion: false,
            require_witnessed: false,
            require_status: false,
            status_max_age: None,
            accept_suspended: false,
            strict_revocation: false,
            i_am_audience: false,
            min_pq_from_override: None,
            expected_aud: None,
            expected_nonce: None,
        }
    }
}

/// A disclosure as it travels with a receipt: the base64url text of an RFC 9901 disclosure.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct Disclosure {
    /// The base64url text, as the issuer delivered it.
    pub encoded: String,
}

impl Disclosure {
    /// Wraps the base64url text of a disclosure.
    #[must_use]
    pub fn new(encoded: impl Into<String>) -> Self {
        Self {
            encoded: encoded.into(),
        }
    }
}

/// A proof of the nullifier set, the CBOR map of profile section 6.5.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct SmtProof {
    /// The CBOR bytes of the proof.
    pub cbor: Vec<u8>,
}

impl SmtProof {
    /// Wraps the CBOR bytes of a proof.
    #[must_use]
    pub fn new(cbor: Vec<u8>) -> Self {
        Self { cbor }
    }
}

/// The identity an agent presents with a mandate (profile section 6.3).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum AgentIdentity<'a> {
    /// A compact workload identity token.
    Wit(&'a str),
    /// A DER certificate.
    Svid(&'a [u8]),
}

/// The inputs of a verification besides the receipt (profile section 6.3).
///
/// Only the trust bundle is required. Every other input is absent by default, and a verification that is given one
/// that this version does not verify says so in its report instead of ignoring it.
#[derive(Clone, Copy, Debug)]
#[non_exhaustive]
pub struct Inputs<'a> {
    /// The trust bundle, already accepted with [`TrustBundle::from_anchor`] or [`TrustBundle::verify_chain`].
    pub trust_bundle: &'a TrustBundle,
    /// The disclosures of the receipt (step 8).
    pub disclosures: Option<&'a [Disclosure]>,
    /// The key-binding JWT of a presentation (step 9).
    pub kb_jwt: Option<&'a str>,
    /// A cached status list token (step 10): the state it gives is the state as of its `iat`.
    pub status_list_token: Option<&'a [u8]>,
    /// A checkpoint of the log (step 11).
    pub checkpoint: Option<&'a [u8]>,
    /// The inclusion receipt of the receipt (step 11).
    pub inclusion_receipt: Option<&'a [u8]>,
    /// The attestations of the evidence (step 12).
    pub attestations: &'a [&'a [u8]],
    /// The policy document the receipt names (step 13).
    pub policy_document: Option<&'a [u8]>,
    /// The nullifier proofs (step 14).
    pub nullifier_proofs: &'a [SmtProof],
    /// The receipt that `prev` names (step 15).
    pub prev_receipt: Option<&'a [u8]>,
    /// The mandates that an authorization receipt rests on.
    pub mandate_chain: &'a [&'a [u8]],
    /// The identity of the agent that presented the mandate.
    pub agent_identity: Option<AgentIdentity<'a>>,
}

impl<'a> Inputs<'a> {
    /// The inputs of a verification that has a trust bundle and nothing else.
    #[must_use]
    pub const fn new(trust_bundle: &'a TrustBundle) -> Self {
        Self {
            trust_bundle,
            disclosures: None,
            kb_jwt: None,
            status_list_token: None,
            checkpoint: None,
            inclusion_receipt: None,
            attestations: &[],
            policy_document: None,
            nullifier_proofs: &[],
            prev_receipt: None,
            mandate_chain: &[],
            agent_identity: None,
        }
    }
}
