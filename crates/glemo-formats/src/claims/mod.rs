//! The claims of a receipt payload and the validation of profile section 3.2 step 3.
//!
//! [`Claims::from_value`] reads a parsed payload into typed claims and reports every violation of the rules of
//! profile sections 1.4, 1.5, 2.3 to 2.5, 2.6.5, 2.7.2 and 2.9 that can be decided from the payload alone. The rules
//! that need the signatures, the trust bundle, the clock or the disclosures belong to the later steps and are not
//! applied here: signature policy enforcement (step 4), the decision signer (step 4b), status and time (steps 7 and
//! 10), disclosures (step 8) and the cross-checks against attestations (step 12).
//!
//! Selectively disclosable claims (`sub`, `agent`, `delegator`, `posture` and `authorization`) are normally only
//! digests in the payload. When an issuer left one in the clear it is validated and kept; otherwise its digest is
//! one of [`Claims::sd_digests`]. A disclosed value is validated with `Agent::from_value` and its siblings, and
//! [`is_pseudonym`] for `sub`.
//!
//! Members the profile does not define are not an error. At the top level they are kept in [`Claims::unknown`] unless
//! `crit_claims` names one, which is `E_CRIT_UNSUPPORTED`; private claims live in [`Claims::ext`]. Unknown members
//! inside a structured claim are ignored.

mod ctx;
mod decision;
mod evidence;
mod mandate;
mod scalar;
mod sig_policy;
mod subject;
mod types;

use crate::Code;
use crate::jcs;
use crate::json::{MAX_NESTING, Value};
use alloc::collections::{BTreeMap, BTreeSet};
use alloc::string::String;
use alloc::vec::Vec;
use ctx::{At, Ctx, Members, phase};

pub(crate) use scalar::{is_https_issuer, is_https_uri, is_version_part};

pub use ctx::{DEFAULT_MAX_SKEW, Finding, MAX_FINDINGS_PER_CODE};
pub use decision::{
    Decision, DecisionSignature, HumanReview, Policy, PolicyModel, PqSignature, ReasonCode,
};
pub use evidence::{Attestor, Evidence, Selector, Source, SourceApi, SourceDkim, Tee};
pub use mandate::{
    Authorization, ConsumeLeaf, Executor, FactChecked, Mandate, Nullifier, PayeeCheck, Prev, Sca,
    StatusEvidence, StatusList, Terms,
};
pub use sig_policy::{Cosigner, DecisionSigner, SigPolicy, Signer};
pub use subject::{Agent, Cnf, Delegator, Escrow, Hpke, Posture, TraceCommitment};
pub use types::{
    AttestationMode, AttestorRole, CosignerRole, Date, DecisionMode, Digest, Kind, Outcome,
    PayeeResult, Profile, ProofKind, ScopeClaim, StatusVia, TrustLevel,
};

/// Whether `text` is the pseudonym of a subject: `urn:glemo:sub:` followed by a 32-byte hash (profile section 2.4).
#[must_use]
pub fn is_pseudonym(text: &str) -> bool {
    scalar::is_pseudonym(text)
}

const UNDERSTOOD: [&str; 36] = [
    "iss",
    "jti",
    "iat",
    "nbf",
    "exp",
    "profile",
    "kind",
    "hash_alg",
    "_sd_alg",
    "region_id",
    "aud",
    "txn",
    "prev",
    "crit_claims",
    "sub",
    "agent",
    "delegator",
    "resource",
    "action",
    "posture",
    "cnf",
    "escrow",
    "ext",
    "_sd",
    "evidence",
    "policy",
    "decision",
    "mandate",
    "authorization",
    "payee_check",
    "sca",
    "executor",
    "terms",
    "nullifiers",
    "status",
    "sig_policy",
];

const AUTHORIZATION_ONLY: [&str; 6] = [
    "mandate",
    "authorization",
    "payee_check",
    "sca",
    "executor",
    "terms",
];

const REQUIRED_DISCLOSABLE: [&str; 3] = ["agent", "delegator", "authorization"];

/// The claims of a receipt (profile sections 2.3 to 2.5), as step 3 of section 3.2 validates them.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct Claims {
    /// The issuer, an https URL without query, fragment or trailing slash.
    pub iss: String,
    /// The receipt identifier, a lowercase UUIDv7.
    pub jti: String,
    /// When the receipt was signed, in NumericDate seconds.
    pub iat: u64,
    /// The earliest time the assertion applies, not after `iat` plus the skew.
    pub nbf: Option<u64>,
    /// When the assertion lapses; a lapsed receipt stays verifiable historically.
    pub exp: Option<u64>,
    /// The profile and its version.
    pub profile: Profile,
    /// Whether this is a decision or an authorization.
    pub kind: Kind,
    /// The region of processing and key management.
    pub region_id: String,
    /// The tenant that commissioned the receipt.
    pub aud: Option<String>,
    /// The correlation identifier of the business transaction.
    pub txn: String,
    /// The earlier receipt of the same transaction.
    pub prev: Option<Prev>,
    /// The claims the verifier must understand; all of them are known to this implementation.
    pub crit_claims: Vec<String>,
    /// The pseudonym of the subject, when left in the clear.
    pub sub: Option<String>,
    /// The agent, when left in the clear.
    pub agent: Option<Agent>,
    /// The delegator, when left in the clear.
    pub delegator: Option<Delegator>,
    /// The URI of the resource or business action; required in an authorization receipt.
    pub resource: Option<String>,
    /// The verb that is executed; required in an authorization receipt.
    pub action: Option<String>,
    /// The posture signal, when left in the clear.
    pub posture: Option<Posture>,
    /// The key of the holder that may present the receipt.
    pub cnf: Option<Cnf>,
    /// The reserved auditor escrow.
    pub escrow: Option<Escrow>,
    /// The private claims, keyed by reversed domain or URI; empty when absent.
    pub ext: BTreeMap<String, Value>,
    /// The digests of the selectively disclosable claims of the top level, with any decoys.
    pub sd_digests: Vec<Digest>,
    /// The sources checked; at least one in a decision receipt.
    pub evidence: Vec<Evidence>,
    /// The policy that was evaluated.
    pub policy: Policy,
    /// The result of the evaluation.
    pub decision: Decision,
    /// The mandate used; present exactly in an authorization receipt.
    pub mandate: Option<Mandate>,
    /// What was authorized, when left in the clear.
    pub authorization: Option<Authorization>,
    /// The beneficiary check the executor made.
    pub payee_check: Option<PayeeCheck>,
    /// The strong authentication someone else performed.
    pub sca: Option<Sca>,
    /// The executor; present exactly in an authorization receipt.
    pub executor: Option<Executor>,
    /// The contractual framework; present exactly in an authorization receipt.
    pub terms: Option<Terms>,
    /// The uniqueness proofs, possibly none.
    pub nullifiers: Vec<Nullifier>,
    /// Where the status of the receipt is published.
    pub status: StatusList,
    /// The signatures the receipt must carry.
    pub sig_policy: SigPolicy,
    /// The top-level members this profile does not define, kept as they were written.
    pub unknown: BTreeMap<String, Value>,
}

impl Claims {
    /// Validates a parsed payload with the default clock skew of 300 seconds.
    ///
    /// # Errors
    ///
    /// See [`Claims::from_value_with_skew`].
    pub fn from_value(value: &Value) -> Result<Self, Vec<Finding>> {
        Self::from_value_with_skew(value, DEFAULT_MAX_SKEW)
    }

    /// Validates a parsed payload; `max_skew` is the `max_skew` option of profile section 3.2, in seconds.
    ///
    /// Every violation is reported, in the order of the clauses of step 3: nesting, the profile version, the hash
    /// algorithms, the shape of the claims, the critical claims, the enumerations, the reason codes, the times, the
    /// trust levels and the attestor sets. Within one clause the order is that of the payload. At most
    /// [`MAX_FINDINGS_PER_CODE`] findings of one code are reported. A profile with another major version is reported
    /// alone, because the other rules describe version 1.
    ///
    /// The rules that the profile gives no code for are reported as `E_SCHEMA`: an `evaluated_at` or an `nbf` later
    /// than `iat` plus the skew, a duplicate or malformed `crit_claims`, a digest that appears twice in the payload,
    /// and the cross-claim rules of the mandate.
    ///
    /// # Errors
    ///
    /// Returns the violations found, never an empty list. A value nested deeper than the JSON parser allows is
    /// `E_PARSE`.
    pub fn from_value_with_skew(value: &Value, max_skew: u64) -> Result<Self, Vec<Finding>> {
        let mut ctx = Ctx::new(max_skew);
        let claims = if exceeds_nesting(value) {
            ctx.fail(
                Code::Parse,
                &At::ROOT,
                "nesting is deeper than 32 containers",
            );
            None
        } else {
            ctx.claims(value)
        };
        ctx.finish_with(claims)
    }

    /// Parses `payload`, checks that it is the canonical serialization of what it parses to, and validates the claims
    /// with the default skew (profile section 3.2 step 3).
    ///
    /// # Errors
    ///
    /// See [`Claims::from_payload_with_skew`].
    pub fn from_payload(payload: &[u8]) -> Result<Self, Vec<Finding>> {
        Self::from_payload_with_skew(payload, DEFAULT_MAX_SKEW)
    }

    /// Parses `payload`, checks `JCS(parsed) == payload` and validates the claims.
    ///
    /// # Errors
    ///
    /// A single finding for the whole payload, `E_PARSE` or `E_CANON` as [`crate::FormatError::code`] maps the parser error,
    /// or the findings of [`Claims::from_value_with_skew`].
    pub fn from_payload_with_skew(payload: &[u8], max_skew: u64) -> Result<Self, Vec<Finding>> {
        match jcs::parse_canonical(payload) {
            Ok(value) => Self::from_value_with_skew(&value, max_skew),
            Err(error) => Err(Vec::from([Finding::at_root(error.code(), error.message())])),
        }
    }
}

fn exceeds_nesting(value: &Value) -> bool {
    let mut pending = Vec::from([(value, 1_usize)]);
    while let Some((value, depth)) = pending.pop() {
        match value {
            Value::Array(items) => {
                if depth > MAX_NESTING {
                    return true;
                }
                pending.extend(items.iter().map(|item| (item, depth + 1)));
            }
            Value::Object(members) => {
                if depth > MAX_NESTING {
                    return true;
                }
                pending.extend(members.values().map(|member| (member, depth + 1)));
            }
            Value::Null | Value::Bool(_) | Value::Int(_) | Value::String(_) => {}
        }
    }
    false
}

impl Ctx {
    fn claims(&mut self, value: &Value) -> Option<Claims> {
        let at = &At::ROOT;
        let root = self.object_with_digests(value, at)?;
        let profile = self.field(root, "profile", at, Self::profile);
        if self.has(Code::ProfileUnsupported) {
            return None;
        }
        let kind = self.field(root, "kind", at, |ctx, value, at| {
            ctx.choice(value, at, Kind::from_text)
        });
        let iss = self.field(root, "iss", at, |ctx, value, at| {
            ctx.matching(
                value,
                at,
                is_https_issuer,
                "must be an https URL without query, fragment or trailing slash",
            )
        });
        let jti = self.field(root, "jti", at, Self::uuid);
        let iat = self.field(root, "iat", at, Self::natural);
        let nbf = self.optional(root, "nbf", at, Self::natural);
        let exp = self.optional(root, "exp", at, Self::natural);
        let hash_alg = self.field(root, "hash_alg", at, Self::sha_256);
        let sd_alg = self.field(root, "_sd_alg", at, Self::sha_256);
        let region_id = self.field(root, "region_id", at, |ctx, value, at| {
            ctx.matching(
                value,
                at,
                scalar::is_region,
                "must match ^[a-z]{2}(-[a-z0-9]+)*$",
            )
        });
        let aud = self.optional(root, "aud", at, |ctx, value, at| {
            ctx.matching(
                value,
                at,
                scalar::is_audience,
                "must be a tenant URN or an https URL",
            )
        });
        let txn = self.field(root, "txn", at, Self::text);
        let prev = self.optional(root, "prev", at, Self::prev);
        let crit_claims = self.optional(root, "crit_claims", at, Self::crit_claims);
        let sub = self.optional(root, "sub", at, Self::pseudonym);
        let agent = self.optional(root, "agent", at, Self::agent);
        let delegator = self.optional(root, "delegator", at, Self::delegator);
        let posture = self.optional(root, "posture", at, Self::posture);
        let cnf = self.optional(root, "cnf", at, Self::cnf);
        let escrow = self.optional(root, "escrow", at, Self::escrow);
        let ext = self.optional(root, "ext", at, Self::ext);
        let sd_digests = self.optional(root, "_sd", at, |ctx, value, at| {
            ctx.payload_digests(value, at, 0)
        });

        let authorization_receipt = kind == Some(Kind::Authorization);
        let evidence = if kind == Some(Kind::Decision) {
            self.field(root, "evidence", at, |ctx, value, at| {
                ctx.list(value, at, 1, Self::evidence)
            })
            .map(Some)
        } else {
            self.optional(root, "evidence", at, |ctx, value, at| {
                ctx.list(value, at, 0, Self::evidence)
            })
        };
        let evidence = evidence.map(|list| {
            let list = list.unwrap_or_default();
            self.unique_evidence_ids(&list, &at.key("evidence"));
            list
        });
        let policy = self.field(root, "policy", at, Self::policy);
        let decision = self.field(root, "decision", at, |ctx, value, at| {
            ctx.decision(value, at, kind)
        });

        let resource = self.required_for(root, "resource", at, authorization_receipt, Self::uri);
        let action = self.required_for(root, "action", at, authorization_receipt, Self::text);
        let mandate = self.required_for(root, "mandate", at, authorization_receipt, Self::mandate);
        let executor =
            self.required_for(root, "executor", at, authorization_receipt, Self::executor);
        let terms = self.required_for(root, "terms", at, authorization_receipt, Self::terms);
        let authorization = self.optional(root, "authorization", at, Self::authorization);
        let payee_check = self.optional(root, "payee_check", at, Self::payee_check);
        let sca = self.optional(root, "sca", at, Self::sca);
        if kind == Some(Kind::Decision) {
            for name in AUTHORIZATION_ONLY {
                if root.contains_key(name) {
                    self.schema(&at.key(name), "allowed only in an authorization receipt");
                }
            }
        }
        let nullifiers = self.optional(root, "nullifiers", at, |ctx, value, at| {
            ctx.list(value, at, 0, Self::nullifier)
        });
        let status = self.field(root, "status", at, Self::status);
        let sig_policy = self.field(root, "sig_policy", at, |ctx, value, at| {
            ctx.sig_policy(value, at, kind)
        });

        if authorization_receipt {
            let hidden = REQUIRED_DISCLOSABLE
                .iter()
                .filter(|name| !root.contains_key(**name))
                .count();
            if let Some(digests) = &sd_digests {
                if digests.as_ref().map_or(0, Vec::len) < hidden {
                    self.schema(
                        &at.key("_sd"),
                        "needs a digest for every required claim that is not in the clear",
                    );
                }
            }
        }
        self.check_times(iat, nbf, decision.as_ref());
        if let (Some(mandate), Some(decision)) = (&mandate, &decision) {
            self.check_mandate_use(mandate.as_ref(), decision);
        }
        hash_alg?;
        sd_alg?;
        let mut unknown = BTreeMap::new();
        for (name, member) in root {
            if !UNDERSTOOD.contains(&name.as_str()) {
                unknown.insert(name.clone(), member.clone());
            }
        }
        Some(Claims {
            iss: iss?,
            jti: jti?,
            iat: iat?,
            nbf: nbf?,
            exp: exp?,
            profile: profile?,
            kind: kind?,
            region_id: region_id?,
            aud: aud?,
            txn: txn?,
            prev: prev?,
            crit_claims: crit_claims?.unwrap_or_default(),
            sub: sub?,
            agent: agent?,
            delegator: delegator?,
            resource: resource?,
            action: action?,
            posture: posture?,
            cnf: cnf?,
            escrow: escrow?,
            ext: ext?.unwrap_or_default(),
            sd_digests: sd_digests?.unwrap_or_default(),
            evidence: evidence?,
            policy: policy?,
            decision: decision?,
            mandate: mandate?,
            authorization: authorization?,
            payee_check: payee_check?,
            sca: sca?,
            executor: executor?,
            terms: terms?,
            nullifiers: nullifiers?.unwrap_or_default(),
            status: status?,
            sig_policy: sig_policy?,
            unknown,
        })
    }

    fn profile(&mut self, value: &Value, at: &At<'_>) -> Option<Profile> {
        let text = self.string(value, at)?;
        match Profile::parse(text) {
            Some(profile) if profile.major == 1 => Some(profile),
            _ => {
                self.fail(
                    Code::ProfileUnsupported,
                    at,
                    "only glemo-receipt/1.MINOR is supported",
                );
                None
            }
        }
    }

    fn crit_claims(&mut self, value: &Value, at: &At<'_>) -> Option<Vec<String>> {
        let items = self.array(value, at)?;
        let mut valid = true;
        if items.is_empty() {
            self.schema(at, "must not be empty");
            valid = false;
        }
        let mut names = Vec::new();
        let mut seen = BTreeSet::new();
        for (index, item) in items.iter().enumerate() {
            let at_item = at.index(index);
            let Some(name) = self.text(item, &at_item) else {
                valid = false;
                continue;
            };
            if !seen.insert(name.clone()) {
                self.schema(&at_item, "names a claim twice");
                valid = false;
            } else if !UNDERSTOOD.contains(&name.as_str()) {
                self.fail(
                    Code::CritUnsupported,
                    &at_item,
                    "names a claim this implementation does not understand",
                );
                valid = false;
            }
            names.push(name);
        }
        valid.then_some(names)
    }

    fn required_for<T>(
        &mut self,
        members: &Members,
        name: &str,
        at: &At<'_>,
        required: bool,
        read: impl FnOnce(&mut Self, &Value, &At<'_>) -> Option<T>,
    ) -> Option<Option<T>> {
        if required {
            self.field(members, name, at, read).map(Some)
        } else {
            self.optional(members, name, at, read)
        }
    }

    fn unique_evidence_ids(&mut self, evidence: &[Evidence], at: &At<'_>) {
        let mut seen = BTreeSet::new();
        for (index, entry) in evidence.iter().enumerate() {
            if !seen.insert(entry.id.as_str()) {
                self.schema(
                    &at.index(index).key("id"),
                    "must be unique within the receipt",
                );
            }
        }
    }

    fn check_times(
        &mut self,
        iat: Option<u64>,
        nbf: Option<Option<u64>>,
        decision: Option<&Decision>,
    ) {
        let Some(iat) = iat else {
            return;
        };
        let limit = iat.saturating_add(self.max_skew);
        if let Some(Some(nbf)) = nbf {
            if nbf > limit {
                self.fail_in(
                    phase::TIME,
                    Code::Schema,
                    &At::ROOT.key("nbf"),
                    "must not be later than iat plus the skew",
                );
            }
        }
        if let Some(decision) = decision {
            if decision.evaluated_at > limit {
                self.fail_in(
                    phase::TIME,
                    Code::Schema,
                    &At::ROOT.key("decision").key("evaluated_at"),
                    "must not be later than iat plus the skew",
                );
            }
        }
    }

    fn check_mandate_use(&mut self, mandate: Option<&Mandate>, decision: &Decision) {
        let Some(mandate) = mandate else {
            return;
        };
        let invalid = decision.outcome == Outcome::NotMet
            && decision
                .reason_codes
                .iter()
                .any(|reason| reason.code == "MANDATE_INVALID");
        if mandate.use_index == 0 && !invalid {
            self.schema(
                &At::ROOT.key("mandate").key("use_index"),
                "0 is only for a NOT_MET result with the reason MANDATE_INVALID",
            );
        }
    }
}
