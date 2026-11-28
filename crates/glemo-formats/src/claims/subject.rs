use super::ctx::{At, Ctx, DEFAULT_MAX_SKEW, Finding, Members};
use super::scalar;
use super::types::Digest;
use crate::Code;
use crate::json::Value;
use alloc::collections::BTreeMap;
use alloc::string::String;
use alloc::vec::Vec;

/// The `agent` claim (profile section 2.4): the agent that acts under a mandate.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct Agent {
    /// The SPIFFE ID or workload identity token subject.
    pub id: String,
    /// The thumbprint of the agent's key, the one of the mandate's `cnf`.
    pub jkt: String,
    /// The hash of the workload identity token that was presented.
    pub wit_hash: Option<Digest>,
    /// The trust domain of the agent.
    pub trust_domain: Option<String>,
    /// The salted commitment to the agent's reasoning trace.
    pub trace_commitment: Option<TraceCommitment>,
}

/// `agent.trace_commitment`.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct TraceCommitment {
    /// The commitment.
    pub commitment: Digest,
    /// The operator that keeps the trace.
    pub retained_by: String,
    /// Until when the trace is kept, in NumericDate seconds.
    pub retention_until: u64,
}

/// The `delegator` claim (profile section 2.4).
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct Delegator {
    /// The `type` member: `user` or `system`; values of later minor versions are kept as written.
    pub kind: String,
    /// The pseudonym of the delegator.
    pub id: String,
}

/// The `posture` claim (profile section 2.4): a signal, never a verdict.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct Posture {
    /// `low`, `medium`, `high` or `unknown`; values of later minor versions are kept as written.
    pub risk_state: String,
    /// The hash of the signals.
    pub signals_hash: Digest,
}

/// The `cnf` claim (RFC 7800, profile section 2.5.7): the key of the holder.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum Cnf {
    /// The public key itself, as the members of a JWK.
    Jwk(BTreeMap<String, Value>),
    /// The thumbprint of the public key.
    Jkt(Digest),
}

/// The `escrow` claim (profile section 2.9): a reserved format.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct Escrow {
    /// The thumbprint of the auditor's HPKE key.
    pub auditor_kid: String,
    /// The encrypted disclosure.
    pub hpke: Hpke,
    /// The claims the ciphertext commits to.
    pub commits_to: Vec<String>,
}

/// `escrow.hpke`.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct Hpke {
    /// The key encapsulation mechanism, opaque to this profile.
    pub kem: String,
    /// The key derivation function.
    pub kdf: String,
    /// The AEAD algorithm.
    pub aead: String,
    /// The encapsulated key.
    pub enc: Vec<u8>,
    /// The ciphertext.
    pub ct: Vec<u8>,
}

macro_rules! standalone {
    ($type:ident, $reader:ident, $what:literal) => {
        impl $type {
            #[doc = concat!("Validates `value` as ", $what, ", as a disclosure of it would carry it.")]
            ///
            /// # Errors
            ///
            /// Returns every violation of the rules of the profile, with paths relative to `value`.
            pub fn from_value(value: &Value) -> Result<Self, Vec<Finding>> {
                let mut ctx = Ctx::new(DEFAULT_MAX_SKEW);
                let outcome = ctx.$reader(value, &At::ROOT);
                ctx.finish_with(outcome)
            }
        }
    };
}

standalone!(Agent, agent, "an `agent` claim");
standalone!(Delegator, delegator, "a `delegator` claim");
standalone!(Posture, posture, "a `posture` claim");

impl Ctx {
    pub(super) fn agent(&mut self, value: &Value, at: &At<'_>) -> Option<Agent> {
        let members = self.object(value, at)?;
        let id = self.field(members, "id", at, Self::uri);
        let jkt = self.field(members, "jkt", at, Self::kid);
        let wit_hash = self.optional(members, "wit_hash", at, Self::digest);
        let trust_domain = self.optional(members, "trust_domain", at, Self::text);
        let trace_commitment =
            self.optional(members, "trace_commitment", at, Self::trace_commitment);
        Some(Agent {
            id: id?,
            jkt: jkt?,
            wit_hash: wit_hash?,
            trust_domain: trust_domain?,
            trace_commitment: trace_commitment?,
        })
    }

    fn trace_commitment(&mut self, value: &Value, at: &At<'_>) -> Option<TraceCommitment> {
        let members = self.object(value, at)?;
        let alg = self.field(members, "alg", at, Self::sha_256);
        let commitment = self.field(members, "commitment", at, Self::digest);
        let retained_by = self.field(members, "retained_by", at, Self::text);
        let retention_until = self.field(members, "retention_until", at, Self::natural);
        alg?;
        Some(TraceCommitment {
            commitment: commitment?,
            retained_by: retained_by?,
            retention_until: retention_until?,
        })
    }

    pub(super) fn sha_256(&mut self, value: &Value, at: &At<'_>) -> Option<()> {
        let name = self.string(value, at)?;
        if name == "sha-256" {
            Some(())
        } else {
            self.fail(Code::HashAlg, at, "must be sha-256");
            None
        }
    }

    pub(super) fn delegator(&mut self, value: &Value, at: &At<'_>) -> Option<Delegator> {
        let members = self.object(value, at)?;
        let kind = self.field(members, "type", at, Self::text);
        let id = self.field(members, "id", at, Self::pseudonym);
        Some(Delegator {
            kind: kind?,
            id: id?,
        })
    }

    pub(super) fn posture(&mut self, value: &Value, at: &At<'_>) -> Option<Posture> {
        let members = self.object(value, at)?;
        let risk_state = self.field(members, "risk_state", at, Self::text);
        let signals_hash = self.field(members, "signals_hash", at, Self::digest);
        Some(Posture {
            risk_state: risk_state?,
            signals_hash: signals_hash?,
        })
    }

    pub(super) fn cnf(&mut self, value: &Value, at: &At<'_>) -> Option<Cnf> {
        let members = self.object(value, at)?;
        match (members.get("jwk"), members.get("jkt")) {
            (Some(jwk), None) => self
                .object(jwk, &at.key("jwk"))
                .map(|jwk| Cnf::Jwk(jwk.clone())),
            (None, Some(jkt)) => self.digest(jkt, &at.key("jkt")).map(Cnf::Jkt),
            _ => {
                self.schema(at, "must have exactly one of jwk and jkt");
                None
            }
        }
    }

    pub(super) fn escrow(&mut self, value: &Value, at: &At<'_>) -> Option<Escrow> {
        let members = self.object(value, at)?;
        let auditor_kid = self.field(members, "auditor_kid", at, Self::kid);
        let hpke = self.field(members, "hpke", at, Self::hpke);
        let commits_to = self.field(members, "commits_to", at, |ctx, value, at| {
            ctx.list(value, at, 1, Self::text)
        });
        let proof = match members.get("proof") {
            None | Some(Value::Null) => Some(()),
            Some(_) => {
                self.schema(&at.key("proof"), "must be null in version 1");
                None
            }
        };
        proof?;
        Some(Escrow {
            auditor_kid: auditor_kid?,
            hpke: hpke?,
            commits_to: commits_to?,
        })
    }

    fn hpke(&mut self, value: &Value, at: &At<'_>) -> Option<Hpke> {
        let members = self.object(value, at)?;
        let kem = self.field(members, "kem", at, Self::text);
        let kdf = self.field(members, "kdf", at, Self::text);
        let aead = self.field(members, "aead", at, Self::text);
        let enc = self.field(members, "enc", at, Self::bytes);
        let ct = self.field(members, "ct", at, Self::bytes);
        Some(Hpke {
            kem: kem?,
            kdf: kdf?,
            aead: aead?,
            enc: enc?,
            ct: ct?,
        })
    }

    pub(super) fn ext(&mut self, value: &Value, at: &At<'_>) -> Option<Members> {
        let members = self.object(value, at)?;
        let mut valid = true;
        for name in members.keys() {
            if !scalar::is_ext_key(name) {
                self.schema(
                    &at.key(name),
                    "a private claim is named by a reversed domain or a URI",
                );
                valid = false;
            }
        }
        valid.then(|| members.clone())
    }
}
