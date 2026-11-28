use super::ctx::{At, Ctx};
use super::scalar;
use super::types::{DecisionMode, Digest, Kind, Outcome};
use crate::Code;
use crate::header::Alg;
use crate::json::Value;
use alloc::string::String;
use alloc::vec::Vec;

/// The `policy` claim (profile section 2.5.2).
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct Policy {
    /// The stable identifier of the tenant policy.
    pub id: String,
    /// The human-readable version, informative.
    pub version: String,
    /// The hash of the canonical Policy Document.
    pub policy_hash: Digest,
    /// The engine name and version, such as `glemo-ir/0.4.2`.
    pub engine_version: String,
    /// The hash of the published evaluator binary.
    pub engine_hash: Digest,
    /// The hash of the canonical input document.
    pub inputs_hash: Digest,
    /// The hash of the canonical output document.
    pub outputs_hash: Digest,
    /// The model used by the evaluation, absent in version 1.
    pub model: Option<PolicyModel>,
}

/// `policy.model` (profile section 2.5.2).
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct PolicyModel {
    /// The model identifier.
    pub id: String,
    /// The model version.
    pub version: String,
    /// The hash of the model.
    pub model_hash: Digest,
}

/// The `decision` claim (profile section 2.5.3).
///
/// The decider's signature is only modelled here. `mode`, `signed_by` and `signature` are optional because step 4b of
/// profile section 3.2 reports their absence under its own codes. `mode` is required in a decision receipt; all three
/// are forbidden in an authorization receipt, whose decision is the issuer's.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct Decision {
    /// The result of the evaluation.
    pub outcome: Outcome,
    /// The reasons of the result, never empty unless the outcome is `MET`.
    pub reason_codes: Vec<ReasonCode>,
    /// When the policy was evaluated, in NumericDate seconds.
    pub evaluated_at: u64,
    /// The channel for human review, if any.
    pub human_review: Option<HumanReview>,
    /// Who asserts the decision; required in a `decision` receipt and absent from an `authorization` receipt.
    pub mode: Option<DecisionMode>,
    /// The `kid` of the decider's key.
    pub signed_by: Option<String>,
    /// The decider's signature over the decision input.
    pub signature: Option<DecisionSignature>,
}

/// One entry of `decision.reason_codes`.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct ReasonCode {
    /// The reason, in the namespace of the policy.
    pub code: String,
    /// The identifier of the determining rule.
    pub rule_id: String,
    /// `deny`, `review` or `info`; other values of later minor versions are kept as written.
    pub severity: Option<String>,
}

/// `decision.human_review`.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct HumanReview {
    /// Whether a human review is available.
    pub available: bool,
    /// The URI of the review channel.
    pub channel: String,
}

/// `decision.signature`: the decider's signature, carried inside the payload.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct DecisionSignature {
    /// `ES256` or `ML-DSA-65`.
    pub alg: Alg,
    /// The `kid` of the signing key.
    pub kid: String,
    /// The signature bytes.
    pub sig: Vec<u8>,
    /// The post-quantum signature of a decider that also signs with `ML-DSA-65`.
    pub pq_sig: Option<PqSignature>,
}

/// `decision.signature.pq_sig`.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct PqSignature {
    /// Always `ML-DSA-65`.
    pub alg: Alg,
    /// The `kid` of the signing key.
    pub kid: String,
    /// The signature bytes.
    pub sig: Vec<u8>,
}

const DECIDER_ALGS: [Alg; 2] = [Alg::Es256, Alg::MlDsa65];

impl Ctx {
    pub(super) fn policy(&mut self, value: &Value, at: &At<'_>) -> Option<Policy> {
        let members = self.object(value, at)?;
        let id = self.field(members, "id", at, |ctx, value, at| {
            ctx.matching(
                value,
                at,
                scalar::is_policy_id,
                "must be a policy slug or a URI",
            )
        });
        let version = self.field(members, "version", at, Self::text);
        let policy_hash = self.field(members, "policy_hash", at, Self::digest);
        let engine_version = self.field(members, "engine_version", at, |ctx, value, at| {
            ctx.matching(
                value,
                at,
                scalar::is_token,
                "must be a non-empty token without whitespace",
            )
        });
        let engine_hash = self.field(members, "engine_hash", at, Self::digest);
        let inputs_hash = self.field(members, "inputs_hash", at, Self::digest);
        let outputs_hash = self.field(members, "outputs_hash", at, Self::digest);
        let model = self.optional(members, "model", at, Self::policy_model);
        Some(Policy {
            id: id?,
            version: version?,
            policy_hash: policy_hash?,
            engine_version: engine_version?,
            engine_hash: engine_hash?,
            inputs_hash: inputs_hash?,
            outputs_hash: outputs_hash?,
            model: model?,
        })
    }

    fn policy_model(&mut self, value: &Value, at: &At<'_>) -> Option<PolicyModel> {
        let members = self.object(value, at)?;
        let id = self.field(members, "id", at, Self::text);
        let version = self.field(members, "version", at, Self::text);
        let model_hash = self.field(members, "model_hash", at, Self::digest);
        Some(PolicyModel {
            id: id?,
            version: version?,
            model_hash: model_hash?,
        })
    }

    pub(super) fn decision(
        &mut self,
        value: &Value,
        at: &At<'_>,
        kind: Option<Kind>,
    ) -> Option<Decision> {
        let members = self.object(value, at)?;
        let outcome = self.field(members, "outcome", at, |ctx, value, at| {
            ctx.choice(value, at, Outcome::from_text)
        });
        let reason_codes = self.optional(members, "reason_codes", at, |ctx, value, at| {
            ctx.list(value, at, 0, Self::reason_code)
        });
        let evaluated_at = self.field(members, "evaluated_at", at, Self::natural);
        let human_review = self.optional(members, "human_review", at, Self::human_review);
        let mode_reader = |ctx: &mut Self, value: &Value, at: &At<'_>| {
            ctx.choice(value, at, DecisionMode::from_text)
        };
        let mode = match kind {
            Some(Kind::Decision) => self.field(members, "mode", at, mode_reader).map(Some),
            Some(Kind::Authorization) => {
                if members.contains_key("mode") {
                    self.schema(&at.key("mode"), "belongs to decision receipts only");
                    None
                } else {
                    Some(None)
                }
            }
            _ => self.optional(members, "mode", at, mode_reader),
        };
        let (signed_by, signature) = if kind == Some(Kind::Authorization) {
            for name in ["signed_by", "signature"] {
                if members.contains_key(name) {
                    self.schema(&at.key(name), "belongs to decision receipts only");
                }
            }
            (Some(None), Some(None))
        } else {
            (
                self.optional(members, "signed_by", at, Self::kid),
                self.optional(members, "signature", at, Self::decision_signature),
            )
        };
        let unexplained = reason_codes
            .as_ref()
            .is_some_and(|reasons| reasons.as_ref().is_none_or(Vec::is_empty));
        if outcome.is_some_and(|outcome| outcome != Outcome::Met) && unexplained {
            self.fail(
                Code::ReasonRequired,
                &at.key("reason_codes"),
                "a result other than MET needs at least one reason code",
            );
        }
        Some(Decision {
            outcome: outcome?,
            reason_codes: reason_codes?.unwrap_or_default(),
            evaluated_at: evaluated_at?,
            human_review: human_review?,
            mode: mode?,
            signed_by: signed_by?,
            signature: signature?,
        })
    }

    fn reason_code(&mut self, value: &Value, at: &At<'_>) -> Option<ReasonCode> {
        let members = self.object(value, at)?;
        let code = self.field(members, "code", at, |ctx, value, at| {
            ctx.matching(
                value,
                at,
                scalar::is_reason_code,
                "must match ^[A-Z][A-Z0-9_]{2,63}$",
            )
        });
        let rule_id = self.field(members, "rule_id", at, Self::text);
        let severity = self.optional(members, "severity", at, Self::text);
        Some(ReasonCode {
            code: code?,
            rule_id: rule_id?,
            severity: severity?,
        })
    }

    fn human_review(&mut self, value: &Value, at: &At<'_>) -> Option<HumanReview> {
        let members = self.object(value, at)?;
        let available = self.field(members, "available", at, Self::boolean);
        let channel = self.field(members, "channel", at, Self::uri);
        Some(HumanReview {
            available: available?,
            channel: channel?,
        })
    }

    fn decision_signature(&mut self, value: &Value, at: &At<'_>) -> Option<DecisionSignature> {
        let members = self.object(value, at)?;
        let alg = self.field(members, "alg", at, |ctx, value, at| {
            ctx.alg_in(value, at, &DECIDER_ALGS)
        });
        let kid = self.field(members, "kid", at, Self::kid);
        let sig = self.field(members, "sig", at, Self::bytes);
        let pq_sig = self.optional(members, "pq_sig", at, Self::pq_signature);
        Some(DecisionSignature {
            alg: alg?,
            kid: kid?,
            sig: sig?,
            pq_sig: pq_sig?,
        })
    }

    fn pq_signature(&mut self, value: &Value, at: &At<'_>) -> Option<PqSignature> {
        let members = self.object(value, at)?;
        let alg = self.field(members, "alg", at, |ctx, value, at| {
            ctx.alg_in(value, at, &[Alg::MlDsa65])
        });
        let kid = self.field(members, "kid", at, Self::kid);
        let sig = self.field(members, "sig", at, Self::bytes);
        Some(PqSignature {
            alg: alg?,
            kid: kid?,
            sig: sig?,
        })
    }
}
