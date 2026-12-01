//! Verification of a receipt, profile section 3.2: steps 1 to 7 in the order the profile fixes, the decision signer of
//! step 4b, the chain of step 15 and the result of step 16.
//!
//! Step 8 verifies the disclosures that the receipt carries and the ones the caller supplies, and applies them. Step 9
//! verifies the key-binding JWT of a presentation ([`key_binding`]). Step 10 verifies the status
//! list token that the caller supplies and reads the state of the receipt in it (the same check as
//! [`verify_status_list_token`](crate::verify_status_list_token)), as of the date of the list. Steps 11 to 14 need
//! inputs that this version does not verify (the checkpoint and inclusion receipts, the attestations, the policy
//! document and the nullifier proofs). Without those inputs they report `skipped`, and an input that is given, or an
//! inclusion receipt attached to the receipt, gets a check with the status `unsupported` and a result that is never
//! `valid`.

use crate::disclosure;
use crate::key_binding;
use crate::options::{Inputs, VerifyOptions};
use crate::report::{
    AssertedBy, Check, CheckStatus, Report, Result3, StatusInfo, StatusState, TRUST_BUNDLE,
    TransparencyInfo,
};
use crate::sig::{Es256, MlDsa65, PublicKey, SigError, SignatureBackend};
use crate::status::{self, Subject};
use crate::trust::{TrustBundle, Trusted};
use alloc::collections::{BTreeMap, BTreeSet};
use alloc::format;
use alloc::string::{String, ToString};
use alloc::vec::Vec;
use glemo_formats::claims::{Claims, Cosigner, Date, DecisionMode, Kind, ScopeClaim, SigPolicy};
use glemo_formats::envelope::Envelope;
use glemo_formats::header::{Alg, ProtectedHeader};
use glemo_formats::json::{self, Value};
use glemo_formats::trust_bundle::Key;
use glemo_formats::{Code, FormatError, base64url, jcs};
use sha2::{Digest, Sha256};

pub(crate) const PROFILE: &str = "glemo-receipt/1.0";
const DECISION_TYP: &str = "glemo-decision+jwt";
const ISSUER_SCOPE: [ScopeClaim; 7] = [
    ScopeClaim::Header,
    ScopeClaim::Evidence,
    ScopeClaim::Policy,
    ScopeClaim::Nullifiers,
    ScopeClaim::Status,
    ScopeClaim::Sub,
    ScopeClaim::Aud,
];

/// Verifies a receipt against the trust bundle in `inputs` at the time in `opts` (profile section 3.2).
///
/// The function does no I/O, reads no clock and is deterministic in its arguments. Whatever `receipt` holds, it
/// returns a [`Report`]: a malformed receipt is an `invalid` result, never a panic.
///
/// Steps 1 to 10, 15 and 16 are verified, with the decision signer of step 4b and the clock of the trust bundle; step 16
/// is the result: `invalid` when a check failed, `indeterminate` when none failed and an input or a requirement is not
/// met, and `valid` otherwise. A receipt with `cnf` needs a key-binding JWT, in `signatures[0].header.kb_jwt` or in
/// [`Inputs::kb_jwt`], unless the verifier is its audience and says so; a key-binding JWT that is given is always
/// verified, and a failure of step 9 is `E_KB_JWT` or `E_KB_REQUIRED`. A `kb_jwt` member anywhere else than the first
/// unprotected header, at the top level, directly in a signature entry or in the header of a later signature, is
/// `E_KB_JWT` whatever `cnf` and [`VerifyOptions::i_am_audience`] say; only one inside a protected header is ignored.
///
/// Step 10 runs when [`Inputs::status_list_token`] is given. The token must be signed by keys of the one
/// `status_list_issuers` entry of the trust bundle whose `uri_prefix` starts its `sub`, which must be the
/// `status.status_list.uri` of the receipt; the state at `status.status_list.idx` is then read as of the `iat` of the
/// list, which the report names in [`StatusInfo::as_of`](crate::StatusInfo::as_of), and is never the state now. A list
/// that is older than the receipt says nothing of it, and a list that has expired says nothing of the state now unless
/// the mode is historical or the entry is `INVALID` or `CONSUMED`; both leave the state `unknown`, as does a missing
/// list, which makes the result `indeterminate` with [`VerifyOptions::require_status`]. A failure of step 10 is the
/// last check of the report. Steps 11 to 14 are not part of this version: without their inputs they are reported
/// `skipped`, and an input for one of them makes the result `indeterminate` through a check with the status
/// `unsupported`.
#[must_use]
pub fn verify_receipt(receipt: &[u8], inputs: &Inputs<'_>, opts: &VerifyOptions) -> Report {
    let mut run = Run::default();
    let _ = run.steps(receipt, inputs, opts);
    run.finish()
}

#[derive(Default)]
struct Run {
    checks: Vec<Check>,
    claims: Option<Value>,
    asserted_by: Option<AssertedBy>,
    status: Option<StatusInfo>,
    transparency: Option<TransparencyInfo>,
    failed: bool,
    incomplete: bool,
    state_failed: bool,
}

struct Halt;

type Flow<T = ()> = Result<T, Halt>;

impl Run {
    fn record(
        &mut self,
        id: impl Into<String>,
        status: CheckStatus,
        code: Option<Code>,
        detail: impl Into<String>,
    ) {
        self.checks.push(Check {
            id: id.into(),
            status,
            code,
            detail: detail.into(),
        });
    }

    fn pass(&mut self, id: &str, detail: &str) {
        self.record(id, CheckStatus::Pass, None, detail);
    }

    fn warn(&mut self, id: &str, code: Code, detail: &str) {
        self.record(id, CheckStatus::Warn, Some(code), detail);
    }

    fn skip(&mut self, id: &str, code: Option<Code>, detail: &str) {
        self.record(id, CheckStatus::Skipped, code, detail);
    }

    fn unsupported(&mut self, id: &str, what: &str) {
        self.incomplete = true;
        self.record(
            id,
            CheckStatus::Unsupported,
            None,
            format!("{what}: not supported in this version, so it was not verified and nothing is concluded from it"),
        );
    }

    fn fail_check(&mut self, id: impl Into<String>, code: Code, detail: impl Into<String>) {
        self.failed = true;
        self.record(id, CheckStatus::Fail, Some(code), detail);
    }

    fn fail(&mut self, id: &str, code: Code, detail: impl Into<String>) -> Halt {
        self.fail_check(id, code, detail);
        Halt
    }

    fn steps(&mut self, receipt: &[u8], inputs: &Inputs<'_>, opts: &VerifyOptions) -> Flow {
        let envelope = self.envelope(receipt)?;
        let (claims, root) = self.payload(&envelope, opts)?;
        let cosigners = self.signature_policy(&envelope, &claims, opts)?;
        let bundle = inputs.trust_bundle;
        self.bundle_clock(bundle, opts)?;
        self.decision_signer(&claims, &root, bundle, opts)?;
        let slots = self.keys(&envelope, &claims, &cosigners, bundle, opts)?;
        self.signatures(&envelope, &claims, &cosigners, &slots)?;
        self.time(&claims, opts)?;
        self.claims = Some(root);
        self.later_steps(&envelope, &claims, inputs, opts)
    }

    fn finish(self) -> Report {
        let result = if self.failed {
            Result3::Invalid
        } else if self.incomplete {
            Result3::Indeterminate
        } else {
            Result3::Valid
        };
        let accepted = result != Result3::Invalid;
        Report {
            result,
            checks: self.checks,
            asserted_by: self.asserted_by.filter(|_| accepted),
            claims: self.claims.filter(|_| accepted),
            status: self.status.filter(|_| accepted || self.state_failed),
            transparency: self.transparency.filter(|_| accepted),
            profile: PROFILE.to_string(),
        }
    }

    fn envelope(&mut self, receipt: &[u8]) -> Flow<Envelope> {
        match Envelope::parse(receipt) {
            Ok(envelope) => {
                self.pass("envelope", "a JWS General object within the size limit");
                self.pass("headers", "every protected header is acceptable");
                Ok(envelope)
            }
            Err(error @ (FormatError::Size | FormatError::Parse)) => {
                Err(self.fail("envelope", error.code(), error.to_string()))
            }
            Err(error) => {
                self.pass("envelope", "a JWS General object within the size limit");
                Err(self.fail("headers", error.code(), error.to_string()))
            }
        }
    }

    fn payload(&mut self, envelope: &Envelope, opts: &VerifyOptions) -> Flow<(Claims, Value)> {
        let root = match jcs::parse_canonical(envelope.payload()) {
            Ok(root) => root,
            Err(error) => return Err(self.fail("payload", error.code(), error.to_string())),
        };
        match Claims::from_value_with_skew(&root, u64::from(opts.max_skew)) {
            Ok(claims) => {
                self.pass(
                    "payload",
                    "the payload is canonical and follows the profile",
                );
                Ok((claims, root))
            }
            Err(findings) => {
                for finding in findings {
                    let at = if finding.path.is_empty() {
                        "payload"
                    } else {
                        &finding.path
                    };
                    self.fail_check("payload", finding.code, format!("{at}: {}", finding.detail));
                }
                Err(Halt)
            }
        }
    }

    /// Step 4. Returns, for each signature after the signers, the index of the cosigner it belongs to.
    fn signature_policy(
        &mut self,
        envelope: &Envelope,
        claims: &Claims,
        opts: &VerifyOptions,
    ) -> Flow<Vec<usize>> {
        const ID: &str = "sig_policy";
        let policy = &claims.sig_policy;
        let signatures = envelope.signatures();
        let signers = policy.signers.len();
        if signatures.len() < signers {
            return Err(self.fail(
                ID,
                Code::SigPolicyUnmet,
                "the receipt has fewer signatures than sig_policy.signers",
            ));
        }
        for (index, (signer, signature)) in policy.signers.iter().zip(signatures).enumerate() {
            let header = signature.header();
            if header.alg != signer.alg || header.kid != signer.kid {
                return Err(self.fail(
                    ID,
                    Code::SigPolicyUnmet,
                    format!(
                        "signature {index} is not the alg and kid of sig_policy.signers[{index}]"
                    ),
                ));
            }
        }
        for (position, required) in policy.required_algs.iter().enumerate() {
            let repeated = policy.required_algs[..position].contains(required);
            let listed = policy
                .signers
                .iter()
                .filter(|signer| signer.alg == *required)
                .count();
            if repeated || listed != 1 {
                return Err(self.fail(
                    ID,
                    Code::SigPolicyUnmet,
                    format!("required_algs[{position}] is not the alg of exactly one signer"),
                ));
            }
        }
        if post_quantum_required(claims.iat, policy.min_pq_from, opts.min_pq_from_override)
            && !policy.required_algs.contains(&Alg::MlDsa65)
        {
            return Err(self.fail(
                ID,
                Code::SigPolicyUnmet,
                "a post-quantum signature is required from min_pq_from and required_algs has none",
            ));
        }
        let exact = match policy.signers.as_slice() {
            [first, second, ..] => {
                matches!(first.alg, Alg::Es256 | Alg::EdDsa)
                    && second.alg == Alg::MlDsa65
                    && policy.required_algs == [first.alg, Alg::MlDsa65]
            }
            _ => false,
        };
        if !exact {
            return Err(self.fail(
                ID,
                Code::SigPolicyUnmet,
                "signers and required_algs are not ES256 (or EdDSA) first and ML-DSA-65 second",
            ));
        }
        let decision_kids: Vec<&str> = policy
            .decision_signer
            .iter()
            .map(|signer| signer.kid.as_str())
            .chain(claims.decision.signature.iter().flat_map(|signature| {
                [
                    Some(signature.kid.as_str()),
                    signature.pq_sig.as_ref().map(|pq| pq.kid.as_str()),
                ]
                .into_iter()
                .flatten()
            }))
            .collect();
        for (position, cosigner) in policy.cosigners.iter().enumerate() {
            let kid = cosigner.kid.as_str();
            let repeated = policy.cosigners[..position]
                .iter()
                .any(|earlier| earlier.kid == kid);
            let signs_otherwise = policy.signers.iter().any(|signer| signer.kid == kid)
                || decision_kids.contains(&kid);
            if repeated || signs_otherwise {
                return Err(self.fail(
                    ID,
                    Code::SigPolicyUnmet,
                    format!(
                        "the key of cosigner {position} is also another cosigner, a signer or the decision signer"
                    ),
                ));
            }
        }
        let mut matched = BTreeSet::new();
        let mut cosigners = Vec::new();
        for (index, signature) in signatures.iter().enumerate().skip(signers) {
            let header = signature.header();
            let declared = policy
                .cosigners
                .iter()
                .enumerate()
                .find(|(position, cosigner)| {
                    !matched.contains(position)
                        && cosigner.alg == header.alg
                        && cosigner.kid == header.kid
                });
            let Some((position, _)) = declared else {
                return Err(self.fail(
                    ID,
                    Code::SigUnexpected,
                    format!("signature {index} matches no cosigner of sig_policy"),
                ));
            };
            matched.insert(position);
            cosigners.push(position);
        }
        let mut missing = Vec::new();
        for (position, cosigner) in policy.cosigners.iter().enumerate() {
            if matched.contains(&position) {
                continue;
            }
            if cosigner.required {
                return Err(self.fail(
                    ID,
                    Code::SigPolicyUnmet,
                    format!("the required cosigner {position} did not sign"),
                ));
            }
            missing.push(position);
        }
        if missing.is_empty() {
            self.pass(ID, "the signatures are the ones sig_policy declares");
        }
        for position in missing {
            self.warn(
                ID,
                Code::CosignerMissing,
                &format!("the optional cosigner {position} did not sign"),
            );
        }
        Ok(cosigners)
    }

    fn bundle_clock(&mut self, bundle: &TrustBundle, opts: &VerifyOptions) -> Flow {
        match bundle.check_clock(opts.now, opts.historical) {
            Ok(None) => self.pass(TRUST_BUNDLE, "the trust bundle is current"),
            Ok(Some(code)) => self.warn(
                TRUST_BUNDLE,
                code,
                "the trust bundle has expired and is used as a historical record",
            ),
            Err(error) => return Err(self.fail(TRUST_BUNDLE, error.code, error.detail)),
        }
        Ok(())
    }

    /// Step 4b.
    fn decision_signer(
        &mut self,
        claims: &Claims,
        root: &Value,
        bundle: &TrustBundle,
        opts: &VerifyOptions,
    ) -> Flow {
        const ID: &str = "decision_signer";
        let issuer = |decision: &str| AssertedBy {
            decision: decision.to_string(),
            evidence: claims.iss.clone(),
            policy: claims.iss.clone(),
        };
        let policy = &claims.sig_policy;
        let decision = &claims.decision;
        let mode = match (claims.kind, decision.mode) {
            (Kind::Authorization, _) => {
                let v1: BTreeSet<ScopeClaim> = ISSUER_SCOPE.iter().copied().collect();
                if policy.issuer_scope.is_some() && !scope_is(policy, &v1) {
                    return Err(self.fail(
                        ID,
                        Code::IssuerScope,
                        "an authorization receipt asserts the v1 issuer_scope without decision",
                    ));
                }
                self.skip(
                    ID,
                    None,
                    "an authorization receipt has no decision signer: the issuer decides",
                );
                self.asserted_by = Some(issuer(&claims.iss));
                return Ok(());
            }
            (_, Some(mode)) => mode,
            (_, None) => {
                return Err(self.fail(ID, Code::Schema, "a decision receipt has no decision.mode"));
            }
        };
        let scope = |with_decision: bool| -> BTreeSet<ScopeClaim> {
            ISSUER_SCOPE
                .iter()
                .copied()
                .chain(with_decision.then_some(ScopeClaim::Decision))
                .collect()
        };
        let scope_matches = |expected: &BTreeSet<ScopeClaim>| scope_is(policy, expected);
        if mode == DecisionMode::IssuerVerdict {
            if !scope_matches(&scope(true)) {
                return Err(self.fail(
                    ID,
                    Code::IssuerScope,
                    "an issuer_verdict decision needs an issuer_scope that includes decision",
                ));
            }
            self.warn(
                ID,
                Code::ModeIssuerVerdict,
                "the issuer asserts the decision itself",
            );
            self.asserted_by = Some(issuer(&claims.iss));
            return Ok(());
        }

        let Some(signer) = policy
            .decision_signer
            .as_ref()
            .filter(|signer| signer.required)
        else {
            return Err(self.fail(
                ID,
                Code::DecisionSignerPolicy,
                "sig_policy declares no decision_signer with required set",
            ));
        };
        if decision.signed_by.as_deref() != Some(signer.kid.as_str()) {
            return Err(self.fail(
                ID,
                Code::DecisionSignerMismatch,
                "decision.signed_by is not the kid of the decision signer",
            ));
        }
        let Some(signature) = decision
            .signature
            .as_ref()
            .filter(|signature| signature.kid == signer.kid)
        else {
            return Err(self.fail(
                ID,
                Code::DecisionSignerMissing,
                "decision.signature is absent or by another kid than the decision signer",
            ));
        };
        if signature.alg != signer.alg {
            return Err(self.fail(
                ID,
                Code::DecisionSignerMismatch,
                "decision.signature.alg is not the alg of the decision signer",
            ));
        }
        let Some(input) = decision_input(root) else {
            return Err(self.fail(
                ID,
                Code::DecisionSigInvalid,
                "the decision input cannot be rebuilt from the payload",
            ));
        };
        let mut verified =
            Vec::from([(signer.kid.as_str(), signature.alg, signature.sig.as_slice())]);
        match (&signature.pq_sig, signer.pq_alg) {
            (Some(pq), _) => verified.push((pq.kid.as_str(), pq.alg, pq.sig.as_slice())),
            (None, Some(_)) => {
                return Err(self.fail(
                    ID,
                    Code::DecisionSigInvalid,
                    "the decision signer declares a post-quantum algorithm and decision.signature has no pq_sig",
                ));
            }
            (None, None) => {}
        }
        let mut warned = false;
        for (kid, alg, sig) in verified {
            let Some(trusted) = bundle.decider_key(&signer.operator_id, kid) else {
                return Err(self.fail(
                    ID,
                    Code::DecisionKeyUnknown,
                    "the key of the decision is not a decider key of the operator in the trust bundle",
                ));
            };
            match key_window(
                trusted.entry,
                claims.iat,
                opts,
                Code::DecisionKeyNotValidAtIat,
            ) {
                Ok(None) => {}
                Ok(Some(code)) => {
                    warned = true;
                    self.warn(ID, code, "the key of the decision was revoked after iat");
                }
                Err(code) => {
                    return Err(self.fail(ID, code, "the key of the decision is not valid at iat"));
                }
            }
            let Ok(key) = trusted.key() else {
                return Err(self.fail(
                    ID,
                    Code::DecisionKeyUnknown,
                    "this verifier does not implement the algorithm of the key of the decision",
                ));
            };
            let header = jcs::to_vec(&object([
                ("alg", Value::String(alg.as_str().to_string())),
                ("kid", Value::String(kid.to_string())),
                ("typ", Value::String(DECISION_TYP.to_string())),
            ]));
            let signing_input = format!(
                "{}.{}",
                base64url::encode(&header),
                base64url::encode(&input)
            );
            if let Err(error) = verify(alg, key, signing_input.as_bytes(), sig) {
                let code = match error {
                    SigError::AlgMismatch => Code::AlgMismatch,
                    _ => Code::DecisionSigInvalid,
                };
                return Err(self.fail(ID, code, "the signature of the decision does not verify"));
            }
        }
        if !scope_matches(&scope(false)) {
            return Err(self.fail(
                ID,
                Code::IssuerScope,
                "issuer_scope is not the v1 list without decision",
            ));
        }
        if !warned {
            self.pass(ID, "the decision is signed by the declared decision signer");
        }
        self.asserted_by = Some(issuer(&signer.kid));
        Ok(())
    }

    /// Step 5. Returns the key of each signature; `None` marks the signature of an optional cosigner whose key cannot
    /// be used.
    fn keys<'b>(
        &mut self,
        envelope: &Envelope,
        claims: &Claims,
        cosigners: &[usize],
        bundle: &'b TrustBundle,
        opts: &VerifyOptions,
    ) -> Flow<Vec<Option<&'b PublicKey>>> {
        const ID: &str = "keys";
        let mut slots = Vec::with_capacity(envelope.signatures().len());
        let mut warned = false;
        for (index, signature) in envelope.signatures().iter().enumerate() {
            let header = signature.header();
            let cosigner = cosigner_at(claims, cosigners, index);
            let trusted = match cosigner {
                None => bundle.issuer_key(&claims.iss, &header.kid),
                Some(cosigner) => bundle.cosigner_key(cosigner.role, &cosigner.kid),
            };
            let resolved = trusted
                .ok_or(Code::KeyUnknown)
                .and_then(|trusted| usable(trusted, header, claims.iat, opts));
            match (resolved, cosigner) {
                (Ok((key, warning)), _) => {
                    if let Some(code) = warning {
                        warned = true;
                        self.warn(
                            ID,
                            code,
                            &format!("the key of signature {index} was revoked after iat"),
                        );
                    }
                    slots.push(Some(key));
                }
                (Err(_), Some(cosigner)) if !cosigner.required => slots.push(None),
                (Err(code), _) => {
                    return Err(self.fail(
                        ID,
                        code,
                        format!("the key of signature {index} cannot be used"),
                    ));
                }
            }
        }
        if !warned {
            self.pass(
                ID,
                "every key resolves in the trust bundle and was valid at iat",
            );
        }
        Ok(slots)
    }

    /// Step 6.
    fn signatures(
        &mut self,
        envelope: &Envelope,
        claims: &Claims,
        cosigners: &[usize],
        slots: &[Option<&PublicKey>],
    ) -> Flow {
        for (index, signature) in envelope.signatures().iter().enumerate() {
            let id = format!("signature.{index}");
            let optional = cosigner_at(claims, cosigners, index).is_some_and(|c| !c.required);
            let outcome = match (
                slots.get(index).copied().flatten(),
                envelope.signing_input(index),
            ) {
                (Some(key), Some(input)) => {
                    verify(signature.header().alg, key, &input, signature.signature())
                        .map_err(SigError::code)
                }
                (None, _) => Err(Code::KeyUnknown),
                (Some(_), None) => Err(Code::SigInvalid),
            };
            match outcome {
                Ok(()) => self.record(
                    id,
                    CheckStatus::Pass,
                    None,
                    "the signature verifies over the signing input",
                ),
                Err(_) if optional => self.record(
                    id,
                    CheckStatus::Warn,
                    Some(Code::CosignerInvalid),
                    "the signature of an optional cosigner does not verify",
                ),
                Err(code) => self.fail_check(id, code, "the signature does not verify"),
            }
        }
        if self.failed { Err(Halt) } else { Ok(()) }
    }

    /// Step 7.
    fn time(&mut self, claims: &Claims, opts: &VerifyOptions) -> Flow {
        const ID: &str = "time";
        let skew = u64::from(opts.max_skew);
        let ahead = opts.now.saturating_add(skew);
        if claims.iat > ahead {
            return Err(self.fail(
                ID,
                Code::TimeIatFuture,
                "iat is in the future beyond the skew",
            ));
        }
        if claims.nbf.is_some_and(|nbf| nbf > ahead) {
            return Err(self.fail(ID, Code::TimeNbf, "nbf is in the future beyond the skew"));
        }
        let expired = claims
            .exp
            .is_some_and(|exp| opts.now > exp.saturating_add(skew));
        match (expired, opts.historical) {
            (false, _) => self.pass(ID, "iat, nbf and exp agree with the clock"),
            (true, true) => self.warn(
                ID,
                Code::Expired,
                "the receipt has expired and is verified as a historical record",
            ),
            (true, false) => return Err(self.fail(ID, Code::TimeExp, "the receipt has expired")),
        }
        Ok(())
    }

    /// Steps 8 to 15.
    fn later_steps(
        &mut self,
        envelope: &Envelope,
        claims: &Claims,
        inputs: &Inputs<'_>,
        opts: &VerifyOptions,
    ) -> Flow {
        let header = envelope.unprotected();
        self.disclosures(envelope, inputs, opts)?;
        self.key_binding(envelope, claims, inputs, opts)?;

        self.status_list(claims, inputs, opts)?;

        self.transparency = Some(TransparencyInfo {
            log_id: None,
            tree_size: None,
            leaf_index: None,
            checkpoint_timestamp: None,
            witnessed: false,
            witness_count: 0,
            anchored: None,
            as_of: None,
        });
        if inputs.checkpoint.is_some()
            || inputs.inclusion_receipt.is_some()
            || header
                .receipts()
                .is_some_and(|attached| !attached.is_empty())
        {
            self.unsupported(
                "inclusion",
                "the checkpoint and the inclusion receipts, given or attached to the receipt",
            );
        } else {
            self.incomplete |= opts.require_inclusion || opts.require_witnessed;
            self.skip(
                "inclusion",
                Some(Code::InclusionUnknown),
                "no checkpoint or inclusion receipt was given, so inclusion in the log is unknown",
            );
        }

        for (id, what, supplied) in [
            (
                "attestations",
                "the attestations",
                !inputs.attestations.is_empty(),
            ),
            (
                "policy_document",
                "the policy document",
                inputs.policy_document.is_some(),
            ),
            (
                "nullifiers",
                "the nullifier proofs",
                !inputs.nullifier_proofs.is_empty(),
            ),
        ] {
            if supplied {
                self.unsupported(id, what);
            } else {
                self.skip(id, None, "no input was given");
            }
        }

        self.chain(claims, inputs);

        if !inputs.mandate_chain.is_empty() {
            self.unsupported("mandate_chain", "the mandate chain");
        }
        if inputs.agent_identity.is_some() {
            self.unsupported("agent_identity", "the agent identity");
        }
        Ok(())
    }

    /// Step 10.
    fn status_list(&mut self, claims: &Claims, inputs: &Inputs<'_>, opts: &VerifyOptions) -> Flow {
        self.status = Some(StatusInfo {
            state: StatusState::Unknown,
            as_of: None,
            uri: claims.status.uri.clone(),
            idx: Some(claims.status.idx),
        });
        let Some(token) = inputs.status_list_token else {
            self.incomplete |= opts.require_status;
            self.skip(
                "status",
                Some(Code::StatusUnknown),
                "no status list was given, so the current state is unknown",
            );
            return Ok(());
        };
        let subject = Subject {
            uri: Some(&claims.status.uri),
            receipt_iat: Some(claims.iat),
        };
        let outcome = status::evaluate(
            token,
            inputs.trust_bundle,
            subject,
            Some(claims.status.idx),
            opts,
        );
        let fatal = outcome
            .checks
            .iter()
            .any(|check| check.status == CheckStatus::Fail);
        self.checks.extend(outcome.checks);
        match outcome.read {
            Some(read) => {
                self.status = Some(StatusInfo {
                    state: read.state,
                    as_of: Some(read.as_of),
                    uri: claims.status.uri.clone(),
                    idx: Some(claims.status.idx),
                });
                self.state_failed = fatal;
            }
            None => self.incomplete |= opts.require_status,
        }
        if fatal {
            self.failed = true;
            return Err(Halt);
        }
        Ok(())
    }

    /// Step 9.
    fn key_binding(
        &mut self,
        envelope: &Envelope,
        claims: &Claims,
        inputs: &Inputs<'_>,
        opts: &VerifyOptions,
    ) -> Flow {
        const ID: &str = "key_binding";
        if envelope.kb_jwt_misplaced() {
            return Err(self.fail(
                ID,
                Code::KbJwt,
                "a key-binding JWT is not in the unprotected header of the first signature, where RFC 9901 section 8.3 puts it: it is at the top level of the receipt, directly in a signature entry or in the unprotected header of a signature other than the first",
            ));
        }
        let text = match (envelope.unprotected().kb_jwt(), inputs.kb_jwt) {
            (Some(carried), Some(apart)) if carried != apart => {
                return Err(self.fail(
                    ID,
                    Code::KbJwt,
                    "the key-binding JWT in the header of the receipt and the one given apart are not the same",
                ));
            }
            (Some(text), _) | (None, Some(text)) => text,
            (None, None) if claims.cnf.is_none() => {
                self.skip(ID, None, "the receipt has no cnf");
                return Ok(());
            }
            (None, None) if opts.i_am_audience => {
                self.skip(
                    ID,
                    None,
                    "the verifier is the audience of the receipt and needs no key binding",
                );
                return Ok(());
            }
            (None, None) => {
                return Err(self.fail(
                    ID,
                    Code::KbRequired,
                    "the receipt has cnf and no key-binding JWT was given",
                ));
            }
        };
        let apart: Vec<&str> = inputs
            .disclosures
            .unwrap_or(&[])
            .iter()
            .map(|disclosure| disclosure.encoded.as_str())
            .collect();
        match key_binding::verify(envelope, claims.cnf.as_ref(), text, &apart, opts) {
            Ok(()) => {
                self.pass(
                    ID,
                    "the key-binding JWT is signed by the holder and bound to this verifier, this transaction and these disclosures",
                );
                Ok(())
            }
            Err(detail) => Err(self.fail(ID, Code::KbJwt, detail)),
        }
    }

    /// Step 8.
    fn disclosures(
        &mut self,
        envelope: &Envelope,
        inputs: &Inputs<'_>,
        opts: &VerifyOptions,
    ) -> Flow {
        const ID: &str = "disclosures";
        let carried = envelope.unprotected().disclosures().unwrap_or(&[]);
        let supplied: Vec<&str> = inputs
            .disclosures
            .unwrap_or(&[])
            .iter()
            .map(|disclosure| disclosure.encoded.as_str())
            .collect();
        let texts = match disclosure::merge(carried, &supplied) {
            Ok(texts) => texts,
            Err(rejection) => return Err(self.fail(ID, rejection.code, rejection.detail)),
        };
        let Some(root) = self.claims.take() else {
            return Err(self.fail(ID, Code::Parse, "the payload is not available"));
        };
        match disclosure::apply(&root, &texts, u64::from(opts.max_skew)) {
            Ok(applied) => {
                self.claims = Some(applied.claims);
                let count = texts.len();
                if count == 0 {
                    self.skip(ID, None, "no disclosures were given");
                } else if applied.short_salt {
                    self.warn(
                        ID,
                        Code::SaltShort,
                        &format!("{count} disclosures applied; a salt has fewer than 128 bits"),
                    );
                } else {
                    self.pass(ID, &format!("{count} disclosures verified and applied"));
                }
                Ok(())
            }
            Err(rejection) => {
                self.claims = Some(root);
                Err(self.fail(ID, rejection.code, rejection.detail))
            }
        }
    }

    /// Step 15.
    fn chain(&mut self, claims: &Claims, inputs: &Inputs<'_>) {
        const ID: &str = "prev";
        let (Some(prev), Some(bytes)) = (&claims.prev, inputs.prev_receipt) else {
            let detail = if claims.prev.is_some() {
                "the previous receipt was not given"
            } else {
                "the receipt names no previous receipt"
            };
            self.skip(ID, None, detail);
            return;
        };
        let previous_payload = Envelope::parse(bytes)
            .ok()
            .map(|envelope| envelope.payload().to_vec());
        let same_payload = previous_payload.as_deref().is_some_and(|payload| {
            Sha256::digest(payload).as_slice() == prev.payload_hash.as_bytes()
        });
        let same_txn = previous_payload
            .as_deref()
            .and_then(|payload| json::parse(payload).ok())
            .is_some_and(|value| match value {
                Value::Object(members) => {
                    members.get("txn") == Some(&Value::String(claims.txn.clone()))
                }
                _ => false,
            });
        if same_payload && same_txn {
            self.pass(
                ID,
                "prev is the hash of the previous receipt, of the same transaction",
            );
        } else {
            self.warn(
                ID,
                Code::PrevMismatch,
                "the previous receipt is not the one prev names, or is of another transaction",
            );
        }
    }
}

/// Whether `issuer_scope` lists exactly the claims of `expected`, each once.
fn scope_is(policy: &SigPolicy, expected: &BTreeSet<ScopeClaim>) -> bool {
    policy.issuer_scope.as_ref().is_some_and(|listed| {
        let distinct: BTreeSet<ScopeClaim> = listed.iter().copied().collect();
        distinct.len() == listed.len() && distinct == *expected
    })
}

fn cosigner_at<'c>(claims: &'c Claims, cosigners: &[usize], index: usize) -> Option<&'c Cosigner> {
    let position = index.checked_sub(claims.sig_policy.signers.len())?;
    claims.sig_policy.cosigners.get(*cosigners.get(position)?)
}

/// The checks of step 5 on a key the trust bundle lists: its algorithm, its validity at `iat` and whether it loads.
fn usable<'b>(
    trusted: Trusted<'b, Key>,
    header: &ProtectedHeader,
    iat: u64,
    opts: &VerifyOptions,
) -> Result<(&'b PublicKey, Option<Code>), Code> {
    if trusted.entry.alg.known() != Some(&header.alg) {
        return Err(Code::AlgMismatch);
    }
    let warning = key_window(trusted.entry, iat, opts, Code::KeyNotValidAtIat)?;
    let key = trusted.key().map_err(SigError::code)?;
    key.check_header(header).map_err(SigError::code)?;
    Ok((key, warning))
}

/// The validity of a key at `iat` (profile section 3.2 step 5 and section 3.5): `not_valid` outside `nbf` to `exp`,
/// `E_KEY_REVOKED` when the key was revoked at or before `iat` less the skew, or at all under strict revocation, and
/// the warning `W_KEY_REVOKED_AFTER_IAT` otherwise.
fn key_window(
    key: &Key,
    iat: u64,
    opts: &VerifyOptions,
    not_valid: Code,
) -> Result<Option<Code>, Code> {
    if iat < key.nbf || iat > key.exp {
        return Err(not_valid);
    }
    let Some(revoked_at) = key.revoked_at else {
        return Ok(None);
    };
    if iat >= revoked_at.saturating_sub(u64::from(opts.max_skew)) || opts.strict_revocation {
        return Err(Code::KeyRevoked);
    }
    Ok(Some(Code::KeyRevokedAfterIat))
}

pub(crate) fn verify(
    alg: Alg,
    key: &PublicKey,
    message: &[u8],
    signature: &[u8],
) -> Result<(), SigError> {
    match alg {
        Alg::Es256 => Es256.verify(key, message, signature),
        Alg::MlDsa65 => MlDsa65.verify(key, message, signature),
        _ => Err(SigError::KeyUnsupported),
    }
}

fn object<const N: usize>(members: [(&str, Value); N]) -> Value {
    Value::Object(
        members
            .into_iter()
            .map(|(name, value)| (name.to_string(), value))
            .collect::<BTreeMap<_, _>>(),
    )
}

/// `JCS({ jti, policy_hash, evidence_hash, decision })` of profile section 2.5.3, with `decision` as it is without its
/// `signature`.
fn decision_input(root: &Value) -> Option<Vec<u8>> {
    let Value::Object(members) = root else {
        return None;
    };
    let Some(Value::Object(policy)) = members.get("policy") else {
        return None;
    };
    let Some(Value::Object(decision)) = members.get("decision") else {
        return None;
    };
    let mut decision = decision.clone();
    decision.remove("signature");
    let evidence_hash = Sha256::digest(jcs::to_vec(members.get("evidence")?));
    Some(jcs::to_vec(&object([
        ("jti", members.get("jti")?.clone()),
        ("policy_hash", policy.get("policy_hash")?.clone()),
        (
            "evidence_hash",
            Value::String(base64url::encode(&evidence_hash)),
        ),
        ("decision", Value::Object(decision)),
    ])))
}

/// Whether a post-quantum signature is required for a receipt issued at `iat`: from the earlier of the `min_pq_from` of
/// the receipt and the date the verifier requires.
fn post_quantum_required(iat: u64, min_pq_from: Date, override_from: Option<Date>) -> bool {
    let from = override_from.map_or(day_start(min_pq_from), |date| {
        day_start(min_pq_from).min(day_start(date))
    });
    iat >= from
}

/// The Unix time of the start of `date` in UTC, 0 for a date before 1970.
fn day_start(date: Date) -> u64 {
    let year = i64::from(date.year());
    let month = i64::from(date.month());
    let day = i64::from(date.day());
    let year = if month <= 2 { year - 1 } else { year };
    let era = year.div_euclid(400);
    let year_of_era = year - era * 400;
    let shifted = if month > 2 { month - 3 } else { month + 9 };
    let day_of_year = (153 * shifted + 2).div_euclid(5) + day - 1;
    let day_of_era =
        year_of_era * 365 + year_of_era.div_euclid(4) - year_of_era.div_euclid(100) + day_of_year;
    let days = era * 146_097 + day_of_era - 719_468;
    u64::try_from(days).unwrap_or(0).saturating_mul(86_400)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn at(year: u16, month: u8, day: u8) -> u64 {
        day_start(Date::new(year, month, day).expect("a date"))
    }

    #[test]
    fn day_start_is_the_unix_time_of_midnight_utc() {
        assert_eq!(at(1970, 1, 1), 0);
        assert_eq!(at(1969, 12, 31), 0);
        assert_eq!(at(2000, 3, 1), 951_868_800);
        assert_eq!(at(2024, 2, 29), 1_709_164_800);
        assert_eq!(at(2026, 11, 1), 1_793_491_200);
        assert_eq!(at(2100, 3, 1), 4_107_542_400);
    }

    #[test]
    fn a_post_quantum_signature_is_required_from_the_earlier_date() {
        let policy = Date::new(2026, 11, 1).expect("a date");
        let earlier = Date::new(2026, 1, 1).expect("a date");
        let later = Date::new(2030, 1, 1).expect("a date");
        let iat = 1_793_534_400;
        assert!(post_quantum_required(iat, policy, None));
        assert!(post_quantum_required(iat, policy, Some(later)));
        assert!(post_quantum_required(iat, later, Some(earlier)));
        assert!(!post_quantum_required(iat, later, None));
        assert!(!post_quantum_required(iat, later, Some(later)));
        assert!(!post_quantum_required(1_793_491_199, policy, None));
        assert!(post_quantum_required(1_793_491_200, policy, None));
    }
}
