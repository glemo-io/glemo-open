//! The receipts that the TV-R vectors start from: a decision receipt in the shape of the profile example of section 9,
//! with neutral names, and an authorization receipt in the shape of section 9.7.4.

use crate::bundle::{Roots, measurement_hash};
use crate::keys::Signer;
use crate::receipt::{
    DecisionSignature, Disclosure, Receipt, SigPlan, hash_b64, opaque, pseudonym,
};
use serde_json::{Value, json};

pub(crate) const ISS: &str = "https://issuer.glemo.io";
/// The `iat` of every receipt: 2026-11-01 12:00:00 UTC.
pub(crate) const IAT: u64 = 1_793_534_400;
/// The `exp` of every receipt, 30 days after `iat`.
pub(crate) const EXP: u64 = IAT + 30 * 86_400;
/// The clock of a verification, two minutes after `iat`.
pub(crate) const NOW: u64 = IAT + 120;

/// Every key that the receipt vectors use.
pub(crate) struct Keys {
    pub(crate) roots: Roots,
    pub(crate) issuer_es256: Signer,
    pub(crate) issuer_es256_alt: Signer,
    pub(crate) issuer_ml_dsa: Signer,
    pub(crate) decider: Signer,
    pub(crate) decider_alt: Signer,
    pub(crate) cosigner: Signer,
    pub(crate) attestor_k: Signer,
    pub(crate) attestor_t: Signer,
    pub(crate) es384: Signer,
    /// The key of a holder that a receipt is bound to.
    pub(crate) holder: Signer,
}

impl Keys {
    pub(crate) fn new() -> Self {
        Self {
            roots: Roots::new("a"),
            issuer_es256: Signer::es256("issuer/es256"),
            issuer_es256_alt: Signer::es256("issuer/es256-alt"),
            issuer_ml_dsa: Signer::ml_dsa("issuer/ml-dsa-65"),
            decider: Signer::es256("decider/bank-a"),
            decider_alt: Signer::es256("decider/bank-a-alt"),
            cosigner: Signer::es256("cosigner/bank-a"),
            attestor_k: Signer::es256("attestor/k"),
            attestor_t: Signer::es256("attestor/t"),
            es384: Signer::es384("other/es384"),
            holder: Signer::es256("holder/key-binding"),
        }
    }
}

/// The result a decision receipt reports.
#[derive(Clone, Copy)]
pub(crate) enum Outcome {
    Met,
    NotMet,
    NotCheckable,
}

/// What distinguishes the decision receipts of the vectors.
pub(crate) struct Spec {
    /// Makes the identifiers of the receipt unique.
    pub(crate) n: u64,
    pub(crate) outcome: Outcome,
    /// `decision.mode`: `client_runtime`, `evidence` or `issuer_verdict`.
    pub(crate) mode: &'static str,
    /// Two sources, a TLS session and an API, or only the TLS session.
    pub(crate) two_sources: bool,
}

impl Spec {
    pub(crate) const fn new(n: u64) -> Self {
        Self {
            n,
            outcome: Outcome::Met,
            mode: "client_runtime",
            two_sources: true,
        }
    }
}

fn uuid(prefix: &str, n: u64) -> String {
    format!("{prefix}-{:012x}", 0x3c1d_5a7e_8b00 + n)
}

fn attestor(key: &Signer, role: &str, operator: &str, platform: &str, label: &str) -> Value {
    json!({
        "role": role,
        "kid": key.kid,
        "operator": operator,
        "tee": {"platform": platform, "measurement_hash": measurement_hash(operator, platform)},
        "signed_statement_hash": opaque(label)
    })
}

fn issuer_signatures(keys: &Keys) -> Vec<SigPlan<'_>> {
    vec![
        SigPlan::new(&keys.issuer_es256),
        SigPlan::new(&keys.issuer_ml_dsa),
    ]
}

fn issuer_scope() -> Value {
    json!([
        "header",
        "evidence",
        "policy",
        "nullifiers",
        "status",
        "sub",
        "aud"
    ])
}

/// The decision receipt of the vectors: a payment affordability check on two sources whose decision is signed by the
/// bank, then by the issuer with ES256 and ML-DSA-65.
pub(crate) fn decision_receipt<'k>(keys: &'k Keys, spec: &Spec) -> Receipt<'k> {
    let n = spec.n;
    let income = Disclosure::new(&format!("{n}/income"), Some("value"), &json!(3_600_000));
    let debt = if matches!(spec.outcome, Outcome::NotMet) {
        156_000
    } else {
        96_000
    };
    let debts = Disclosure::new(&format!("{n}/debt"), Some("value"), &json!(debt));
    let balance = Disclosure::new(&format!("{n}/balance"), Some("value"), &json!(180_000));
    let sub_value = pseudonym("acme-pay", "customer-8841", &n.to_string());
    let sub = Disclosure::new(&format!("{n}/sub"), Some("sub"), &json!(sub_value));

    let mut evidence = vec![json!({
        "id": "ev-1",
        "attestation_mode": "two-attestor",
        "trust_level": "tee-integrity",
        "attestation_hash": opaque("ev-1/attestation"),
        "transcript_hash": opaque("ev-1/transcript"),
        "attestors": [
            attestor(&keys.attestor_k, "K", "glemo", "aws-nitro", "ev-1/signed-k"),
            attestor(&keys.attestor_t, "T", "neutral-auditor", "gcp-tdx", "ev-1/signed-t"),
        ],
        "source": {
            "host": "portal.payroll.example",
            "cert_chain_hash": opaque("ev-1/chain"),
            "sct_hashes": [opaque("ev-1/sct-1"), opaque("ev-1/sct-2")]
        },
        "observed_at": IAT - 78,
        "selectors": [
            {"path": "$.statement.annual_income", "type": "integer", "_sd": [income.digest]}
        ]
    })];
    let mut disclosures = vec![income.encoded.clone()];
    if spec.two_sources {
        evidence.push(json!({
            "id": "ev-2",
            "attestation_mode": "api",
            "trust_level": "operational",
            "attestation_hash": opaque("ev-2/attestation"),
            "attestors": [
                attestor(&keys.attestor_k, "fetcher", "glemo", "aws-nitro", "ev-2/signed-fetcher"),
            ],
            "source": {
                "host": "openfinance.bank.example",
                "cert_chain_hash": opaque("ev-2/chain"),
                "sct_hashes": [],
                "api": {"provider": "open-finance-example", "endpoint_id": "accounts.v2.summary"}
            },
            "observed_at": IAT - 70,
            "selectors": [
                {"path": "$.liabilities.monthly_payments_total", "type": "integer", "_sd": [debts.digest]},
                {"path": "$.accounts[0].balances.average_90d", "type": "integer", "_sd": [balance.digest]}
            ]
        }));
        disclosures.push(debts.encoded.clone());
        disclosures.push(balance.encoded.clone());
    }
    disclosures.push(sub.encoded.clone());

    let dti_bp = if matches!(spec.outcome, Outcome::NotMet) {
        5_200
    } else {
        3_200
    };
    let inputs = json!({
        "income_annual": 3_600_000,
        "debt_monthly": debt,
        "balance_avg_90d": 180_000,
        "max_dti_bp": 4500
    });
    let (outcome, reasons, outputs_reasons) = match spec.outcome {
        Outcome::Met => ("MET", json!([]), json!([])),
        Outcome::NotMet => (
            "NOT_MET",
            json!([{"code": "DTI_ABOVE_MAX", "rule_id": "R-104", "severity": "deny"}]),
            json!([{"code": "DTI_ABOVE_MAX", "rule_id": "R-104"}]),
        ),
        Outcome::NotCheckable => (
            "NOT_CHECKABLE",
            json!([{"code": "SOURCE_UNAVAILABLE", "rule_id": "SRC-1", "severity": "review"}]),
            json!([{"code": "SOURCE_UNAVAILABLE", "rule_id": "SRC-1"}]),
        ),
    };
    let outputs =
        json!({"outcome": outcome, "reason_codes": outputs_reasons, "derived": {"dti_bp": dti_bp}});

    let txn = uuid("019a4d2e-7a00-7f11-8c22", n);
    let mut decision = json!({
        "outcome": outcome,
        "reason_codes": reasons,
        "evaluated_at": IAT - 2,
        "human_review": {
            "available": true,
            "channel": format!("https://api.acme-pay.example/review/{txn}")
        },
        "mode": spec.mode,
    });
    let mut sig_policy = json!({
        "required_algs": ["ES256", "ML-DSA-65"],
        "signers": [
            {"alg": "ES256", "kid": keys.issuer_es256.kid},
            {"alg": "ML-DSA-65", "kid": keys.issuer_ml_dsa.kid}
        ],
        "issuer_scope": issuer_scope(),
        "cosigners": [],
        "min_pq_from": "2026-11-01"
    });
    let decider = (spec.mode != "issuer_verdict").then_some(&keys.decider);
    if decider.is_some() {
        decision["signed_by"] = keys.decider.kid.clone().into();
        sig_policy["decision_signer"] = json!({
            "alg": "ES256",
            "kid": keys.decider.kid,
            "operator_id": "operator-bank-a",
            "required": true
        });
    } else {
        sig_policy["issuer_scope"]
            .as_array_mut()
            .expect("an array")
            .push("decision".into());
    }

    let mut digests = vec![
        sub.digest.clone(),
        hash_b64(format!("decoy/{n}/1").as_bytes()),
        hash_b64(format!("decoy/{n}/2").as_bytes()),
    ];
    digests.sort();

    let claims = json!({
        "iss": ISS,
        "jti": uuid("019a4d2e-7c1a-7b3e-9f20", n),
        "iat": IAT,
        "exp": EXP,
        "profile": "glemo-receipt/1.0",
        "kind": "decision",
        "hash_alg": "sha-256",
        "_sd_alg": "sha-256",
        "region_id": "us-east-1",
        "aud": "urn:glemo:tenant:acme-pay",
        "txn": txn,
        "_sd": digests,
        "evidence": evidence,
        "policy": {
            "id": "payment-affordability",
            "version": "3.2.0",
            "policy_hash": opaque("policy"),
            "engine_version": "glemo-ir/0.4.2",
            "engine_hash": opaque("engine"),
            "inputs_hash": hash_b64(&crate::bundle::canonical(&inputs)),
            "outputs_hash": hash_b64(&crate::bundle::canonical(&outputs))
        },
        "decision": decision,
        "nullifiers": [],
        "status": {"status_list": {
            "idx": 184_233 + n,
            "uri": "https://status.glemo.io/receipts/2026-11/07"
        }},
        "sig_policy": sig_policy,
    });
    Receipt {
        claims,
        disclosures,
        decider,
        decider_pq: None,
        decision_signature: DecisionSignature::Honest,
        signatures: issuer_signatures(keys),
        padding: 0,
        key_binding: None,
    }
}

/// The mandate object of an authorization receipt (profile section 2.5.4).
pub(crate) fn mandate() -> Value {
    json!({
        "mandate_hash": opaque("mandate"),
        "jti": "019a4d60-1a2b-7c3d-8e4f-0a1b2c3d4e5f",
        "root_hash": opaque("mandate"),
        "chain": [],
        "kb_jwt_hash": opaque("kb-jwt"),
        "nonce": "n-91ac4e0d2b7f5c63",
        "use_index": 1,
        "consume_leaf": {"log_id": "glemo-log-us-east-1-2026", "leaf_hash": opaque("consume-leaf")},
        "facts_checked": [{"policy_hash": opaque("facts-policy"), "outcome": "MET"}],
        "status_evidence": [{
            "mandate_hash": opaque("mandate"),
            "list_uri": "https://status.glemo.io/mandates/2026-11/03",
            "idx": 55_102,
            "token_iat": IAT - 42,
            "fetched_at": IAT - 2,
            "state": "VALID",
            "via": "tsl"
        }]
    })
}

/// The authorization receipt of the vectors, with the mandate: no `decision.mode`, no decision signer and no decision
/// signature, because the authorization service decides and the issuer is its only signer.
pub(crate) fn authorization_receipt(keys: &Keys, n: u64) -> Receipt<'_> {
    let sub_value = pseudonym("acme-pay", "customer-8841", &n.to_string());
    let sub = Disclosure::new(&format!("{n}/sub"), Some("sub"), &json!(sub_value));
    let agent = Disclosure::new(
        &format!("{n}/agent"),
        Some("agent"),
        &json!({
            "id": "spiffe://agents.acme-pay.example/payments/bot-7",
            "jkt": opaque("agent-jkt"),
            "trust_domain": "agents.acme-pay.example"
        }),
    );
    let delegator = Disclosure::new(
        &format!("{n}/delegator"),
        Some("delegator"),
        &json!({"type": "user", "id": sub_value}),
    );
    let counterparty = opaque("counterparty");
    let authorization_value = json!({
        "ad_index": 0,
        "action": "pay",
        "amount": 248_500,
        "currency": "USD",
        "counterparty_id_hash": counterparty,
        "location": "https://api.bank.example/payments/v1",
        "cumulative_after": 248_500,
        "count_after": 1
    });
    let authorization = Disclosure::new(
        &format!("{n}/authorization"),
        Some("authorization"),
        &authorization_value,
    );
    let balance = Disclosure::new(&format!("{n}/available"), Some("value"), &json!(1_250_000));
    let inputs = json!({
        "mandate_hash": opaque("mandate"),
        "chain": [],
        "action": "pay",
        "amount": 248_500,
        "currency": "USD",
        "counterparty_id_hash": counterparty,
        "location": "https://api.bank.example/payments/v1",
        "now": IAT,
        "facts": [{
            "policy_hash": opaque("facts-policy"),
            "outcome": "MET",
            "receipt_jti": "019a4d6b-5c6d-7e8f-9a0b-1c2d3e4f5a6b",
            "iat": IAT - 900
        }],
        "use_index": 1
    });
    let outputs = json!({"outcome": "MET", "reason_codes": [], "derived": {}});
    let mut digests = vec![
        sub.digest.clone(),
        agent.digest.clone(),
        delegator.digest.clone(),
        authorization.digest.clone(),
        hash_b64(format!("decoy/{n}/1").as_bytes()),
    ];
    digests.sort();
    let claims = json!({
        "iss": ISS,
        "jti": uuid("019a4d6e-0b1c-7d2e-9f30", n),
        "iat": IAT,
        "profile": "glemo-receipt/1.0",
        "kind": "authorization",
        "hash_alg": "sha-256",
        "_sd_alg": "sha-256",
        "region_id": "us-east-1",
        "aud": "urn:glemo:tenant:acme-pay",
        "txn": uuid("019a4d6e-0a00-7e11-8c22", n),
        "prev": {"jti": "019a4d6b-5c6d-7e8f-9a0b-1c2d3e4f5a6b", "payload_hash": opaque("prev-payload")},
        "_sd": digests,
        "resource": "https://api.bank.example/payments/v1",
        "action": "pay",
        "executor": {"id": "https://api.bank.example", "kid": keys.cosigner.kid, "cosign_required": true},
        "terms": {
            "rulebook_id": "glemo-mandate-rulebook",
            "version": "1.0-draft",
            "hash": opaque("rulebook")
        },
        "payee_check": {
            "scheme": "none",
            "result": "not_available",
            "checked_by": "https://api.bank.example",
            "checked_at": IAT - 1
        },
        "evidence": [{
            "id": "ev-1",
            "attestation_mode": "api",
            "trust_level": "operational",
            "attestation_hash": opaque("auth/ev-1/attestation"),
            "attestors": [
                attestor(&keys.attestor_k, "fetcher", "glemo", "aws-nitro", "auth/ev-1/signed-fetcher")
            ],
            "source": {
                "host": "openfinance.bank.example",
                "cert_chain_hash": opaque("auth/ev-1/chain"),
                "sct_hashes": [],
                "api": {"provider": "open-finance-example", "endpoint_id": "accounts.v2.balances"}
            },
            "observed_at": IAT - 1,
            "selectors": [
                {"path": "$.accounts[0].balances.available", "type": "integer", "_sd": [balance.digest]}
            ]
        }],
        "mandate": mandate(),
        "policy": {
            "id": "mandate-validation",
            "version": "1.0.0",
            "policy_hash": opaque("mandate-policy"),
            "engine_version": "glemo-ir/0.4.2",
            "engine_hash": opaque("engine"),
            "inputs_hash": hash_b64(&crate::bundle::canonical(&inputs)),
            "outputs_hash": hash_b64(&crate::bundle::canonical(&outputs))
        },
        "decision": {"outcome": "MET", "reason_codes": [], "evaluated_at": IAT},
        "nullifiers": [{
            "domain": "invoice",
            "value": opaque("nullifier"),
            "set_id": "glemo:nullifiers:invoice:v1",
            "set_version": 4813,
            "set_root": opaque("nullifier-root"),
            "proof_kind": "inserted"
        }],
        "status": {"status_list": {
            "idx": 184_771 + n,
            "uri": "https://status.glemo.io/receipts/2026-11/07"
        }},
        "sig_policy": {
            "required_algs": ["ES256", "ML-DSA-65"],
            "signers": [
                {"alg": "ES256", "kid": keys.issuer_es256.kid},
                {"alg": "ML-DSA-65", "kid": keys.issuer_ml_dsa.kid}
            ],
            "cosigners": [],
            "min_pq_from": "2026-11-01"
        },
        "ext": {"io.glemo.interop": {"intent_hash": opaque("intent")}}
    });
    Receipt {
        claims,
        disclosures: vec![
            sub.encoded,
            agent.encoded,
            delegator.encoded,
            authorization.encoded,
            balance.encoded,
        ],
        decider: None,
        decider_pq: None,
        decision_signature: DecisionSignature::Absent,
        signatures: issuer_signatures(keys),
        padding: 0,
        key_binding: None,
    }
}
