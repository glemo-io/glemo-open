use super::ctx::{At, Ctx};
use super::types::{CosignerRole, Date, Kind, ScopeClaim};
use crate::header::Alg;
use crate::json::Value;
use alloc::string::String;
use alloc::vec::Vec;

/// The `sig_policy` claim (profile section 2.5.8): the signatures a receipt must carry.
///
/// Only its shape is validated here. Enforcing it against `signatures[]`, and the rules for `required_algs`,
/// `issuer_scope` and the decision signer, belong to steps 4 and 4b of profile section 3.2.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct SigPolicy {
    /// The algorithms whose signature must be present and valid.
    pub required_algs: Vec<Alg>,
    /// The `(alg, kid)` pairs of `signatures[]`, in order.
    pub signers: Vec<Signer>,
    /// The key of the decider that signs `decision`.
    pub decision_signer: Option<DecisionSigner>,
    /// The claims the issuer asserts; required in a `decision` receipt.
    pub issuer_scope: Option<Vec<ScopeClaim>>,
    /// The signatures after those of `signers`, possibly none.
    pub cosigners: Vec<Cosigner>,
    /// The date from which a post-quantum signature is required.
    pub min_pq_from: Date,
}

/// One element of `sig_policy.signers`.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct Signer {
    /// The algorithm of the signature.
    pub alg: Alg,
    /// The `kid` of the key.
    pub kid: String,
}

/// `sig_policy.decision_signer`.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct DecisionSigner {
    /// `ES256` or `ML-DSA-65`.
    pub alg: Alg,
    /// The `kid` of the decider's key.
    pub kid: String,
    /// The operator of the key in the key registry.
    pub operator_id: String,
    /// Whether the decider's signature is mandatory.
    pub required: bool,
    /// `ML-DSA-65` when the decider also signs with a post-quantum key.
    pub pq_alg: Option<Alg>,
}

/// One element of `sig_policy.cosigners`.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct Cosigner {
    /// The algorithm of the signature.
    pub alg: Alg,
    /// The `kid` of the key.
    pub kid: String,
    /// What the cosigner vouches for.
    pub role: CosignerRole,
    /// Whether a missing or invalid signature is fatal.
    pub required: bool,
}

const DECIDER_ALGS: [Alg; 2] = [Alg::Es256, Alg::MlDsa65];

impl Ctx {
    pub(super) fn sig_policy(
        &mut self,
        value: &Value,
        at: &At<'_>,
        kind: Option<Kind>,
    ) -> Option<SigPolicy> {
        let members = self.object(value, at)?;
        let required_algs = self.field(members, "required_algs", at, |ctx, value, at| {
            ctx.list(value, at, 1, Self::alg)
        });
        let signers = self.field(members, "signers", at, |ctx, value, at| {
            ctx.list(value, at, 1, Self::signer)
        });
        let decision_signer = if kind == Some(Kind::Authorization) {
            if members.contains_key("decision_signer") {
                self.schema(
                    &at.key("decision_signer"),
                    "belongs to decision receipts only",
                );
            }
            Some(None)
        } else {
            self.optional(members, "decision_signer", at, Self::decision_signer)
        };
        let scope_reader = |ctx: &mut Self, value: &Value, at: &At<'_>| {
            ctx.list(value, at, 0, |ctx, value, at| {
                ctx.choice(value, at, ScopeClaim::from_text)
            })
        };
        let issuer_scope = if kind == Some(Kind::Decision) {
            self.field(members, "issuer_scope", at, scope_reader)
                .map(Some)
        } else {
            self.optional(members, "issuer_scope", at, scope_reader)
        };
        let cosigners = self.optional(members, "cosigners", at, |ctx, value, at| {
            ctx.list(value, at, 0, Self::cosigner)
        });
        let min_pq_from = self.field(members, "min_pq_from", at, |ctx, value, at| {
            let text = ctx.string(value, at)?;
            let date = Date::parse(text);
            if date.is_none() {
                ctx.schema(at, "must be a calendar date, YYYY-MM-DD");
            }
            date
        });
        Some(SigPolicy {
            required_algs: required_algs?,
            signers: signers?,
            decision_signer: decision_signer?,
            issuer_scope: issuer_scope?,
            cosigners: cosigners?.unwrap_or_default(),
            min_pq_from: min_pq_from?,
        })
    }

    fn signer(&mut self, value: &Value, at: &At<'_>) -> Option<Signer> {
        let members = self.object(value, at)?;
        let alg = self.field(members, "alg", at, Self::alg);
        let kid = self.field(members, "kid", at, Self::kid);
        Some(Signer {
            alg: alg?,
            kid: kid?,
        })
    }

    fn decision_signer(&mut self, value: &Value, at: &At<'_>) -> Option<DecisionSigner> {
        let members = self.object(value, at)?;
        let alg = self.field(members, "alg", at, |ctx, value, at| {
            ctx.alg_in(value, at, &DECIDER_ALGS)
        });
        let kid = self.field(members, "kid", at, Self::kid);
        let operator_id = self.field(members, "operator_id", at, Self::text);
        let required = self.field(members, "required", at, Self::boolean);
        let pq_alg = self.optional(members, "pq_alg", at, |ctx, value, at| {
            ctx.alg_in(value, at, &[Alg::MlDsa65])
        });
        Some(DecisionSigner {
            alg: alg?,
            kid: kid?,
            operator_id: operator_id?,
            required: required?,
            pq_alg: pq_alg?,
        })
    }

    fn cosigner(&mut self, value: &Value, at: &At<'_>) -> Option<Cosigner> {
        let members = self.object(value, at)?;
        let alg = self.field(members, "alg", at, Self::alg);
        let kid = self.field(members, "kid", at, Self::kid);
        let role = self.field(members, "role", at, |ctx, value, at| {
            ctx.choice(value, at, CosignerRole::from_text)
        });
        let required = self.field(members, "required", at, Self::boolean);
        Some(Cosigner {
            alg: alg?,
            kid: kid?,
            role: role?,
            required: required?,
        })
    }
}
