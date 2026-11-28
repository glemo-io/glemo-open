//! The claims of a receipt payload (profile sections 1.4, 1.5, 2.3 to 2.5, 2.6.5, 2.7.2 and 2.9) as step 3 of section
//! 3.2 validates them: presence and type of every claim by `kind`, the closed enumerations, the cardinality rules, the
//! `trust_level` and attestor-set rules, and the extension rules.
//!
//! Vectors R-004, R-013, R-014, R-015, R-020 to R-024, R-031, R-037 and R-038 are built here from one valid decision
//! receipt and one valid authorization receipt by changing a single member. Every fixture uses reserved example names
//! and fixed, public byte patterns, so no test needs a key or a network.
//!
//! Validation recurses only as deep as the fixed shape of a receipt. Its peak stack, measured on x86_64 Linux, is
//! between 32 and 48 KB unoptimized and under 8 KB optimized, whatever the number of elements; the stack of the tests
//! that run it in a thread is about three times the unoptimized peak and four times the optimized one.

extern crate alloc;

use alloc::collections::BTreeMap;
use base64ct::{Base64UrlUnpadded, Encoding};
use glemo_formats::claims::{
    Agent, AttestationMode, AttestorRole, Authorization, Claims, Cnf, DEFAULT_MAX_SKEW, Date,
    DecisionMode, Delegator, Digest, Finding, Kind, MAX_FINDINGS_PER_CODE, Outcome, PayeeResult,
    Posture, ProofKind, StatusVia, TrustLevel, is_pseudonym,
};
use glemo_formats::header::Alg;
use glemo_formats::json::{self, Integer, Value};
use glemo_formats::{Code, jcs};
use proptest::prelude::*;
use std::thread;

const SMALL_STACK: usize = if cfg!(debug_assertions) {
    128 * 1024
} else {
    32 * 1024
};

const DECISION: &str = r#"{
  "iss": "https://issuer.example",
  "jti": "019a4d2e-7c1a-7b3e-9f20-3c1d5a7e8b90",
  "iat": 1793534400,
  "exp": 1801310400,
  "profile": "glemo-receipt/1.0",
  "kind": "decision",
  "hash_alg": "sha-256",
  "_sd_alg": "sha-256",
  "region_id": "us-east-1",
  "aud": "urn:glemo:tenant:tenant-a",
  "txn": "019a4d2e-7a00-7f11-8c22-0b4e9d3f6a71",
  "cnf": { "jkt": "@1@" },
  "_sd": ["@2@", "@3@", "@4@"],
  "evidence": [
    {
      "id": "ev-1",
      "attestation_mode": "two-attestor",
      "trust_level": "tee-integrity",
      "attestation_hash": "@5@",
      "transcript_hash": "@6@",
      "attestors": [
        {
          "role": "K", "kid": "@7@", "operator": "operator-a",
          "tee": { "platform": "aws-nitro", "measurement_hash": "@8@" },
          "signed_statement_hash": "@9@"
        },
        {
          "role": "T", "kid": "@10@", "operator": "operator-b",
          "tee": { "platform": "gcp-tdx", "measurement_hash": "@11@" },
          "signed_statement_hash": "@12@"
        }
      ],
      "source": { "host": "portal.example", "cert_chain_hash": "@13@", "sct_hashes": ["@14@", "@15@"] },
      "observed_at": 1793534322,
      "selectors": [ { "path": "$.account.balance_minor", "type": "integer", "_sd": ["@16@"] } ]
    },
    {
      "id": "ev-2",
      "attestation_mode": "api",
      "trust_level": "operational",
      "attestation_hash": "@17@",
      "attestors": [
        {
          "role": "fetcher", "kid": "@18@", "operator": "operator-a",
          "tee": { "platform": "aws-nitro", "measurement_hash": "@8@" },
          "signed_statement_hash": "@19@"
        }
      ],
      "source": {
        "host": "api.example", "cert_chain_hash": "@20@", "sct_hashes": [],
        "api": { "provider": "provider-a", "endpoint_id": "accounts.v2.summary" }
      },
      "observed_at": 1793534330,
      "selectors": [
        { "path": "$.liabilities.monthly_total", "type": "integer", "_sd": ["@21@"] },
        { "path": "$.accounts[0].balances.average_90d", "type": "integer", "_sd": ["@22@"] }
      ]
    }
  ],
  "policy": {
    "id": "affordability-check",
    "version": "3.2.0",
    "policy_hash": "@23@",
    "engine_version": "glemo-ir/0.4.2",
    "engine_hash": "@24@",
    "inputs_hash": "@25@",
    "outputs_hash": "@26@"
  },
  "decision": {
    "outcome": "NOT_MET",
    "reason_codes": [ { "code": "RATIO_ABOVE_MAX", "rule_id": "R-104", "severity": "deny" } ],
    "evaluated_at": 1793534398,
    "human_review": { "available": true, "channel": "https://review.example/cases/1" },
    "mode": "client_runtime",
    "signed_by": "@27@",
    "signature": { "alg": "ES256", "kid": "@27@", "sig": "@SIG@" }
  },
  "nullifiers": [
    {
      "domain": "invoice", "value": "@28@", "set_id": "glemo:nullifiers:invoice:v1",
      "set_version": 4813, "set_root": "@29@", "proof_kind": "inserted"
    }
  ],
  "status": { "status_list": { "idx": 184233, "uri": "https://status.issuer.example/receipts/2026-11/07" } },
  "sig_policy": {
    "required_algs": ["ES256", "ML-DSA-65"],
    "signers": [ { "alg": "ES256", "kid": "@30@" }, { "alg": "ML-DSA-65", "kid": "@31@" } ],
    "decision_signer": { "alg": "ES256", "kid": "@27@", "operator_id": "tenant-a", "required": true },
    "issuer_scope": ["header", "evidence", "policy", "nullifiers", "status", "sub", "aud"],
    "cosigners": [],
    "min_pq_from": "2026-11-01"
  }
}"#;

const AUTHORIZATION: &str = r#"{
  "iss": "https://issuer.example",
  "jti": "019a4d6e-0b1c-7d2e-9f30-1a2b3c4d5e6f",
  "iat": 1793541603,
  "profile": "glemo-receipt/1.0",
  "kind": "authorization",
  "hash_alg": "sha-256",
  "_sd_alg": "sha-256",
  "region_id": "us-east-1",
  "aud": "urn:glemo:tenant:tenant-a",
  "txn": "019a4d6e-0a00-7e11-8c22-7b4e9d3f6a99",
  "prev": { "jti": "019a4d6b-5c6d-7e8f-9a0b-1c2d3e4f5a6b", "payload_hash": "@1@" },
  "_sd": ["@2@", "@3@", "@4@", "@5@", "@6@"],
  "resource": "urn:glemo:resource:records",
  "action": "submit",
  "executor": { "id": "https://executor.example", "kid": "@7@", "cosign_required": true },
  "terms": { "rulebook_id": "rulebook-a", "version": "1.0", "hash": "@8@" },
  "payee_check": { "scheme": "none", "result": "not_available", "checked_by": "https://executor.example", "checked_at": 1793541602 },
  "evidence": [
    {
      "id": "ev-1",
      "attestation_mode": "api",
      "trust_level": "operational",
      "attestation_hash": "@9@",
      "attestors": [
        {
          "role": "fetcher", "kid": "@10@", "operator": "operator-a",
          "tee": { "platform": "aws-nitro", "measurement_hash": "@11@" },
          "signed_statement_hash": "@12@"
        }
      ],
      "source": {
        "host": "api.example", "cert_chain_hash": "@13@", "sct_hashes": [],
        "api": { "provider": "provider-a", "endpoint_id": "accounts.v2.balances" }
      },
      "observed_at": 1793541602,
      "selectors": [ { "path": "$.accounts[0].balances.available", "type": "integer", "_sd": ["@14@"] } ]
    }
  ],
  "mandate": {
    "mandate_hash": "@15@",
    "jti": "019a4d60-1a2b-7c3d-8e4f-0a1b2c3d4e5f",
    "root_hash": "@15@",
    "chain": [],
    "kb_jwt_hash": "@16@",
    "nonce": "n-91ac4e0d2b7f5c63",
    "use_index": 1,
    "consume_leaf": { "log_id": "log-a", "leaf_hash": "@17@" },
    "facts_checked": [ { "policy_hash": "@18@", "outcome": "MET" } ],
    "status_evidence": [
      {
        "mandate_hash": "@15@", "list_uri": "https://status.issuer.example/mandates/2026-11/03", "idx": 55102,
        "token_iat": 1793541560, "fetched_at": 1793541602, "state": "VALID", "via": "tsl"
      }
    ]
  },
  "policy": {
    "id": "mandate-validation",
    "version": "1.0.0",
    "policy_hash": "@19@",
    "engine_version": "glemo-ir/0.4.2",
    "engine_hash": "@20@",
    "inputs_hash": "@21@",
    "outputs_hash": "@22@"
  },
  "decision": { "outcome": "MET", "reason_codes": [], "evaluated_at": 1793541603 },
  "nullifiers": [
    {
      "domain": "invoice", "value": "@23@", "set_id": "glemo:nullifiers:invoice:v1",
      "set_version": 4813, "set_root": "@24@", "proof_kind": "inserted"
    }
  ],
  "status": { "status_list": { "idx": 184771, "uri": "https://status.issuer.example/receipts/2026-11/07" } },
  "sig_policy": {
    "required_algs": ["ES256", "ML-DSA-65"],
    "signers": [ { "alg": "ES256", "kid": "@25@" }, { "alg": "ML-DSA-65", "kid": "@26@" } ],
    "cosigners": [],
    "min_pq_from": "2026-11-01"
  },
  "ext": { "io.example.interop": { "reference": "intent-1" } }
}"#;

fn b64(bytes: &[u8]) -> String {
    Base64UrlUnpadded::encode_string(bytes)
}

fn byte(n: usize) -> u8 {
    u8::try_from(n).expect("a fixture byte")
}

fn h(n: usize) -> String {
    b64(&[byte(n); 32])
}

fn fixture(template: &str) -> Value {
    let mut text = template.replace("@SIG@", &b64(&[0xAB; 64]));
    for n in 1..=40 {
        text = text.replace(&format!("@{n}@"), &h(n));
    }
    json::parse(text.as_bytes()).expect("the fixture is JSON")
}

fn decision() -> Value {
    fixture(DECISION)
}

fn authorization() -> Value {
    fixture(AUTHORIZATION)
}

fn text(source: &str) -> Value {
    Value::String(source.into())
}

fn int(n: i64) -> Value {
    Value::Int(Integer::new(n).expect("an integer in range"))
}

fn raw(source: &str) -> Value {
    json::parse(source.as_bytes()).expect("valid JSON")
}

fn walk<'v>(value: &'v mut Value, pointer: &str) -> &'v mut Value {
    let mut current = value;
    for segment in pointer.split('/').skip(1) {
        current = match current {
            Value::Object(members) => members.get_mut(segment).expect("the member exists"),
            Value::Array(items) => {
                let index: usize = segment.parse().expect("an array index");
                items.get_mut(index).expect("the element exists")
            }
            _ => panic!("{pointer}: not a container"),
        };
    }
    current
}

fn set(value: &mut Value, pointer: &str, new: Value) {
    let Some((parent, name)) = pointer.rsplit_once('/') else {
        *value = new;
        return;
    };
    match walk(value, parent) {
        Value::Object(members) => {
            members.insert(name.into(), new);
        }
        Value::Array(items) => {
            *items
                .get_mut(name.parse::<usize>().expect("an array index"))
                .expect("the element exists") = new;
        }
        _ => panic!("{pointer}: not a container"),
    }
}

fn remove(value: &mut Value, pointer: &str) {
    let (parent, name) = pointer.rsplit_once('/').expect("a pointer with a parent");
    match walk(value, parent) {
        Value::Object(members) => {
            members.remove(name).expect("the member exists");
        }
        Value::Array(items) => {
            items.remove(name.parse().expect("an array index"));
        }
        _ => panic!("{pointer}: not a container"),
    }
}

fn insert(value: &mut Value, pointer: &str, new: Value) {
    set(value, pointer, new);
}

fn with(mut value: Value, pointer: &str, new: Value) -> Value {
    set(&mut value, pointer, new);
    value
}

fn without(mut value: Value, pointer: &str) -> Value {
    remove(&mut value, pointer);
    value
}

fn with_added(mut value: Value, pointer: &str, new: Value) -> Value {
    insert(&mut value, pointer, new);
    value
}

fn parsed(value: &Value) -> Claims {
    Claims::from_value(value).unwrap_or_else(|findings| panic!("rejected: {findings:?}"))
}

fn rejected(value: &Value) -> Vec<Finding> {
    match Claims::from_value(value) {
        Ok(_) => panic!("the claims were accepted"),
        Err(findings) => findings,
    }
}

fn only(value: &Value, code: Code, path: &str) {
    let findings = rejected(value);
    assert_eq!(
        findings
            .iter()
            .map(|finding| (finding.code, finding.path.as_str()))
            .collect::<Vec<_>>(),
        [(code, path)],
        "{findings:?}"
    );
}

fn codes(findings: &[Finding]) -> Vec<Code> {
    findings.iter().map(|finding| finding.code).collect()
}

#[test]
fn decision_receipt_parses_with_every_claim() {
    let claims = parsed(&decision());
    assert_eq!(claims.kind, Kind::Decision);
    assert_eq!(claims.profile.major, 1);
    assert_eq!(claims.profile.minor, 0);
    assert_eq!(claims.iss, "https://issuer.example");
    assert_eq!(claims.jti, "019a4d2e-7c1a-7b3e-9f20-3c1d5a7e8b90");
    assert_eq!(claims.iat, 1_793_534_400);
    assert_eq!(claims.nbf, None);
    assert_eq!(claims.exp, Some(1_801_310_400));
    assert_eq!(claims.region_id, "us-east-1");
    assert_eq!(claims.aud.as_deref(), Some("urn:glemo:tenant:tenant-a"));
    assert_eq!(claims.txn, "019a4d2e-7a00-7f11-8c22-0b4e9d3f6a71");
    assert!(claims.prev.is_none());
    assert!(claims.crit_claims.is_empty());
    assert_eq!(claims.sd_digests.len(), 3);
    assert_eq!(claims.sd_digests[0].as_bytes(), &[2; 32]);
    assert_eq!(claims.sd_digests[0].to_base64url(), h(2));
    let Some(Cnf::Jkt(jkt)) = &claims.cnf else {
        panic!("a thumbprint confirmation");
    };
    assert_eq!(jkt.as_bytes(), &[1; 32]);
    assert!(claims.mandate.is_none());
    assert!(claims.executor.is_none());
    assert!(claims.ext.is_empty());
    assert!(claims.unknown.is_empty());

    let [two, api] = claims.evidence.as_slice() else {
        panic!("two evidence entries");
    };
    assert_eq!(two.id, "ev-1");
    assert_eq!(two.attestation_mode, AttestationMode::TwoAttestor);
    assert_eq!(two.trust_level, TrustLevel::TeeIntegrity);
    assert_eq!(two.attestation_hash.as_bytes(), &[5; 32]);
    assert_eq!(
        two.transcript_hash.map(|hash| *hash.as_bytes()),
        Some([6; 32])
    );
    assert_eq!(two.attestors.len(), 2);
    assert_eq!(two.attestors[0].role, AttestorRole::K);
    assert_eq!(two.attestors[0].operator, "operator-a");
    assert_eq!(two.attestors[0].tee.platform, "aws-nitro");
    assert_eq!(two.attestors[1].role, AttestorRole::T);
    assert_eq!(two.source.host, "portal.example");
    assert_eq!(two.source.sct_hashes.len(), 2);
    assert!(two.source.api.is_none() && two.source.dkim.is_none());
    assert_eq!(two.observed_at, 1_793_534_322);
    assert_eq!(two.selectors[0].path, "$.account.balance_minor");
    assert_eq!(two.selectors[0].value_type, "integer");
    assert_eq!(two.selectors[0].digests.len(), 1);
    assert_eq!(api.attestation_mode, AttestationMode::Api);
    assert_eq!(api.trust_level, TrustLevel::Operational);
    assert!(api.transcript_hash.is_none());
    assert_eq!(api.attestors[0].role, AttestorRole::Fetcher);
    let source_api = api.source.api.as_ref().expect("the api object");
    assert_eq!(source_api.provider, "provider-a");
    assert_eq!(source_api.endpoint_id, "accounts.v2.summary");
    assert_eq!(api.selectors[1].path, "$.accounts[0].balances.average_90d");

    assert_eq!(claims.policy.id, "affordability-check");
    assert_eq!(claims.policy.version, "3.2.0");
    assert_eq!(claims.policy.policy_hash.as_bytes(), &[23; 32]);
    assert_eq!(claims.policy.engine_version, "glemo-ir/0.4.2");
    assert!(claims.policy.model.is_none());

    let decision = &claims.decision;
    assert_eq!(decision.outcome, Outcome::NotMet);
    assert_eq!(decision.reason_codes.len(), 1);
    assert_eq!(decision.reason_codes[0].code, "RATIO_ABOVE_MAX");
    assert_eq!(decision.reason_codes[0].rule_id, "R-104");
    assert_eq!(decision.reason_codes[0].severity.as_deref(), Some("deny"));
    assert_eq!(decision.evaluated_at, 1_793_534_398);
    let review = decision.human_review.as_ref().expect("a review channel");
    assert!(review.available);
    assert_eq!(review.channel, "https://review.example/cases/1");
    assert_eq!(decision.mode, Some(DecisionMode::ClientRuntime));
    assert_eq!(decision.signed_by.as_deref(), Some(h(27).as_str()));
    let signature = decision.signature.as_ref().expect("the decider signature");
    assert_eq!(signature.alg, Alg::Es256);
    assert_eq!(signature.kid, h(27));
    assert_eq!(signature.sig, vec![0xAB; 64]);
    assert!(signature.pq_sig.is_none());

    assert_eq!(claims.nullifiers.len(), 1);
    assert_eq!(claims.nullifiers[0].domain, "invoice");
    assert_eq!(claims.nullifiers[0].set_version, 4813);
    assert_eq!(claims.nullifiers[0].proof_kind, ProofKind::Inserted);
    assert_eq!(claims.status.idx, 184_233);
    assert_eq!(
        claims.status.uri,
        "https://status.issuer.example/receipts/2026-11/07"
    );

    let policy = &claims.sig_policy;
    assert_eq!(policy.required_algs, [Alg::Es256, Alg::MlDsa65]);
    assert_eq!(policy.signers.len(), 2);
    assert_eq!(policy.signers[1].alg, Alg::MlDsa65);
    assert_eq!(policy.signers[1].kid, h(31));
    let signer = policy
        .decision_signer
        .as_ref()
        .expect("the decision signer");
    assert_eq!(signer.alg, Alg::Es256);
    assert_eq!(signer.operator_id, "tenant-a");
    assert!(signer.required);
    assert_eq!(signer.pq_alg, None);
    assert_eq!(policy.issuer_scope.as_ref().map(Vec::len), Some(7));
    assert!(policy.cosigners.is_empty());
    assert_eq!(policy.min_pq_from, Date::new(2026, 11, 1).expect("a date"));
}

#[test]
fn authorization_receipt_parses_with_every_claim() {
    let claims = parsed(&authorization());
    assert_eq!(claims.kind, Kind::Authorization);
    assert_eq!(claims.exp, None);
    let prev = claims.prev.as_ref().expect("a previous receipt");
    assert_eq!(prev.jti, "019a4d6b-5c6d-7e8f-9a0b-1c2d3e4f5a6b");
    assert_eq!(prev.payload_hash.as_bytes(), &[1; 32]);
    assert_eq!(
        claims.resource.as_deref(),
        Some("urn:glemo:resource:records")
    );
    assert_eq!(claims.action.as_deref(), Some("submit"));
    assert!(claims.agent.is_none() && claims.delegator.is_none() && claims.authorization.is_none());
    assert_eq!(claims.sd_digests.len(), 5);
    let executor = claims.executor.as_ref().expect("an executor");
    assert_eq!(executor.id, "https://executor.example");
    assert_eq!(executor.kid.as_deref(), Some(h(7).as_str()));
    assert!(executor.cosign_required);
    let terms = claims.terms.as_ref().expect("terms");
    assert_eq!(terms.rulebook_id, "rulebook-a");
    assert_eq!(terms.hash.as_bytes(), &[8; 32]);
    let payee = claims.payee_check.as_ref().expect("a payee check");
    assert_eq!(payee.scheme, "none");
    assert_eq!(payee.result, PayeeResult::NotAvailable);
    assert_eq!(payee.checked_at, 1_793_541_602);
    assert!(claims.sca.is_none());

    let mandate = claims.mandate.as_ref().expect("a mandate");
    assert_eq!(mandate.jti, "019a4d60-1a2b-7c3d-8e4f-0a1b2c3d4e5f");
    assert_eq!(mandate.mandate_hash, mandate.root_hash);
    assert!(mandate.chain.is_empty());
    assert_eq!(mandate.nonce, "n-91ac4e0d2b7f5c63");
    assert_eq!(mandate.use_index, 1);
    let leaf = mandate.consume_leaf.as_ref().expect("a consume leaf");
    assert_eq!(leaf.log_id, "log-a");
    assert_eq!(leaf.leaf_hash.as_bytes(), &[17; 32]);
    assert_eq!(mandate.facts_checked.len(), 1);
    assert_eq!(mandate.facts_checked[0].policy_hash.as_bytes(), &[18; 32]);
    let evidence = &mandate.status_evidence[0];
    assert_eq!(evidence.idx, 55_102);
    assert_eq!(evidence.token_iat, 1_793_541_560);
    assert_eq!(evidence.fetched_at, 1_793_541_602);
    assert_eq!(evidence.via, StatusVia::Tsl);

    assert_eq!(claims.decision.outcome, Outcome::Met);
    assert_eq!(claims.decision.mode, None);
    assert!(claims.decision.signed_by.is_none() && claims.decision.signature.is_none());
    assert!(claims.sig_policy.decision_signer.is_none());
    assert!(claims.sig_policy.issuer_scope.is_none());
    assert!(claims.ext.contains_key("io.example.interop"));
}

#[test]
fn every_flavour_of_cnf_and_each_plain_disclosable_claim_is_modelled() {
    let mut value = decision();
    set(
        &mut value,
        "/cnf",
        raw(r#"{"jwk":{"kty":"EC","crv":"P-256"}}"#),
    );
    insert(
        &mut value,
        "/sub",
        text(&format!("urn:glemo:sub:{}", h(40))),
    );
    insert(
        &mut value,
        "/agent",
        raw(&format!(
            r#"{{"id":"spiffe://agents.example/bot-7","jkt":"{}","wit_hash":"{}","trust_domain":"agents.example",
                "trace_commitment":{{"alg":"sha-256","commitment":"{}","retained_by":"operator-a","retention_until":1801310400}}}}"#,
            h(32),
            h(33),
            h(34)
        )),
    );
    insert(
        &mut value,
        "/delegator",
        raw(&format!(
            r#"{{"type":"user","id":"urn:glemo:sub:{}"}}"#,
            h(35)
        )),
    );
    insert(
        &mut value,
        "/posture",
        raw(&format!(
            r#"{{"risk_state":"low","signals_hash":"{}"}}"#,
            h(36)
        )),
    );
    insert(
        &mut value,
        "/resource",
        text("https://api.example/v1/things"),
    );
    insert(&mut value, "/action", text("read"));
    insert(
        &mut value,
        "/escrow",
        raw(&format!(
            r#"{{"auditor_kid":"{}","hpke":{{"kem":"X25519MLKEM768","kdf":"HKDF-SHA256","aead":"AES-256-GCM",
                "enc":"{}","ct":"{}"}},"commits_to":["sub"],"proof":null}}"#,
            h(37),
            b64(&[1; 32]),
            b64(&[2; 48])
        )),
    );
    let claims = parsed(&value);
    let Some(Cnf::Jwk(jwk)) = &claims.cnf else {
        panic!("a JWK confirmation");
    };
    assert_eq!(jwk.get("kty"), Some(&text("EC")));
    assert_eq!(
        claims.sub.as_deref(),
        Some(format!("urn:glemo:sub:{}", h(40)).as_str())
    );
    let agent = claims.agent.expect("an agent");
    assert_eq!(agent.id, "spiffe://agents.example/bot-7");
    assert_eq!(agent.jkt, h(32));
    assert_eq!(agent.wit_hash.map(|hash| *hash.as_bytes()), Some([33; 32]));
    assert_eq!(agent.trust_domain.as_deref(), Some("agents.example"));
    let trace = agent.trace_commitment.expect("a trace commitment");
    assert_eq!(trace.retained_by, "operator-a");
    assert_eq!(trace.retention_until, 1_801_310_400);
    let delegator = claims.delegator.expect("a delegator");
    assert_eq!(delegator.kind, "user");
    assert_eq!(claims.posture.expect("a posture").risk_state, "low");
    assert_eq!(
        claims.resource.as_deref(),
        Some("https://api.example/v1/things")
    );
    let escrow = claims.escrow.expect("an escrow");
    assert_eq!(escrow.auditor_kid, h(37));
    assert_eq!(escrow.hpke.kem, "X25519MLKEM768");
    assert_eq!(escrow.hpke.ct.len(), 48);
    assert_eq!(escrow.commits_to, ["sub"]);
}

#[test]
fn r014_a_profile_with_another_major_version_is_unsupported() {
    for profile in [
        "glemo-receipt/2.0",
        "glemo-receipt/0.9",
        "glemo-receipt/10.0",
        "glemo-receipt/01.0",
        "glemo-mandate/1.0",
        "glemo-receipt/1",
        "glemo-receipt/1.",
        "glemo-receipt/1.x",
        "glemo-receipt/1.0.0",
        "glemo-receipt/1.4294967296",
        "glemo-receipt/",
        "Glemo-Receipt/1.0",
        " glemo-receipt/1.0",
        "",
    ] {
        only(
            &with(decision(), "/profile", text(profile)),
            Code::ProfileUnsupported,
            "/profile",
        );
    }
}

#[test]
fn an_unsupported_profile_stops_every_other_check() {
    let mut value = with(decision(), "/profile", text("glemo-receipt/2.0"));
    remove(&mut value, "/evidence");
    set(&mut value, "/hash_alg", text("sha-512"));
    only(&value, Code::ProfileUnsupported, "/profile");
}

#[test]
fn r015_minor_version_with_unknown_claim_is_valid() {
    let mut value = with(decision(), "/profile", text("glemo-receipt/1.3"));
    insert(&mut value, "/novel_claim", raw(r#"{"nested":[1,2,3]}"#));
    let claims = parsed(&value);
    assert_eq!(claims.profile.major, 1);
    assert_eq!(claims.profile.minor, 3);
    assert_eq!(claims.unknown.len(), 1);
    assert_eq!(claims.unknown["novel_claim"], raw(r#"{"nested":[1,2,3]}"#));
    assert!(claims.ext.is_empty());
}

#[test]
fn unknown_members_of_structured_claims_are_ignored() {
    let mut value = with(decision(), "/profile", text("glemo-receipt/1.1"));
    insert(
        &mut value,
        "/decision/appeal_url",
        text("https://appeal.example"),
    );
    insert(&mut value, "/evidence/0/source/network", int(7));
    insert(&mut value, "/sig_policy/future_rule", Value::Bool(true));
    assert_eq!(parsed(&value).decision.outcome, Outcome::NotMet);
}

#[test]
fn r031_a_hash_algorithm_other_than_sha_256_is_rejected() {
    for algorithm in ["sha-512", "SHA-256", "sha256", "sha3-256", ""] {
        only(
            &with(decision(), "/hash_alg", text(algorithm)),
            Code::HashAlg,
            "/hash_alg",
        );
        only(
            &with(decision(), "/_sd_alg", text(algorithm)),
            Code::HashAlg,
            "/_sd_alg",
        );
    }
    let mut both = with(decision(), "/hash_alg", text("sha-512"));
    set(&mut both, "/_sd_alg", text("sha-512"));
    let findings = rejected(&both);
    assert_eq!(codes(&findings), [Code::HashAlg, Code::HashAlg]);
    assert_eq!(findings[0].path, "/hash_alg");
    assert_eq!(findings[1].path, "/_sd_alg");
}

#[test]
fn hash_algorithms_that_are_missing_or_not_strings_are_schema_errors() {
    only(&without(decision(), "/hash_alg"), Code::Schema, "/hash_alg");
    only(&without(decision(), "/_sd_alg"), Code::Schema, "/_sd_alg");
    only(
        &with(decision(), "/hash_alg", int(256)),
        Code::Schema,
        "/hash_alg",
    );
}

#[test]
fn r020_an_authorization_receipt_without_a_mandate_is_a_schema_error() {
    only(
        &without(authorization(), "/mandate"),
        Code::Schema,
        "/mandate",
    );
}

#[test]
fn r021_a_decision_receipt_with_a_mandate_is_a_schema_error() {
    let mandate = authorization();
    let Value::Object(members) = &mandate else {
        panic!("an object");
    };
    let value = with_added(decision(), "/mandate", members["mandate"].clone());
    only(&value, Code::Schema, "/mandate");
}

#[test]
fn authorization_objects_are_a_schema_error_in_a_decision_receipt() {
    let auth = authorization();
    let Value::Object(members) = &auth else {
        panic!("an object");
    };
    for name in ["mandate", "payee_check", "executor", "terms"] {
        let value = with_added(decision(), &format!("/{name}"), members[name].clone());
        only(&value, Code::Schema, &format!("/{name}"));
    }
    let sca =
        raw(r#"{"performed_by":"https://executor.example","method":"passkey","ts":1793541601}"#);
    only(&with_added(decision(), "/sca", sca), Code::Schema, "/sca");
    let detail = raw(&format!(
        r#"{{"ad_index":0,"action":"submit","amount":100,"currency":"USD","counterparty_id_hash":"{}",
            "location":"https://api.example/v1","cumulative_after":100,"count_after":1}}"#,
        h(38)
    ));
    only(
        &with_added(decision(), "/authorization", detail),
        Code::Schema,
        "/authorization",
    );
}

#[test]
fn an_authorization_receipt_needs_its_own_claims() {
    for name in ["executor", "terms", "resource", "action"] {
        only(
            &without(authorization(), &format!("/{name}")),
            Code::Schema,
            &format!("/{name}"),
        );
    }
}

#[test]
fn an_authorization_receipt_needs_digests_for_the_claims_that_are_not_in_the_clear() {
    only(
        &with(authorization(), "/_sd", raw("[]")),
        Code::Schema,
        "/_sd",
    );
    let two = format!(r#"["{}","{}"]"#, h(2), h(3));
    only(
        &with(authorization(), "/_sd", raw(&two)),
        Code::Schema,
        "/_sd",
    );
    only(&without(authorization(), "/_sd"), Code::Schema, "/_sd");

    let mut value = with(authorization(), "/_sd", raw(&format!(r#"["{}"]"#, h(2))));
    insert(
        &mut value,
        "/agent",
        raw(&format!(
            r#"{{"id":"spiffe://agents.example/bot-7","jkt":"{}"}}"#,
            h(32)
        )),
    );
    insert(
        &mut value,
        "/delegator",
        raw(&format!(
            r#"{{"type":"system","id":"urn:glemo:sub:{}"}}"#,
            h(35)
        )),
    );
    assert!(parsed(&value).authorization.is_none());
}

#[test]
fn an_authorization_receipt_may_leave_its_evidence_to_the_previous_receipt() {
    let mut value = authorization();
    remove(&mut value, "/evidence");
    assert!(parsed(&value).evidence.is_empty());
    set(&mut value, "/evidence", raw("[]"));
    assert!(parsed(&value).evidence.is_empty());
}

#[test]
fn a_decision_receipt_needs_evidence_and_a_decision_mode() {
    only(&without(decision(), "/evidence"), Code::Schema, "/evidence");
    only(
        &with(decision(), "/evidence", raw("[]")),
        Code::Schema,
        "/evidence",
    );
    only(
        &without(decision(), "/decision/mode"),
        Code::Schema,
        "/decision/mode",
    );
    only(
        &without(decision(), "/sig_policy/issuer_scope"),
        Code::Schema,
        "/sig_policy/issuer_scope",
    );
}

#[test]
fn every_required_claim_is_required() {
    for pointer in [
        "/iss",
        "/jti",
        "/iat",
        "/profile",
        "/kind",
        "/region_id",
        "/txn",
        "/policy",
        "/decision",
        "/status",
        "/sig_policy",
        "/evidence/0/id",
        "/evidence/0/attestation_mode",
        "/evidence/0/trust_level",
        "/evidence/0/attestation_hash",
        "/evidence/0/attestors",
        "/evidence/0/source",
        "/evidence/0/observed_at",
        "/evidence/0/selectors",
        "/evidence/0/source/host",
        "/evidence/0/source/cert_chain_hash",
        "/evidence/0/source/sct_hashes",
        "/evidence/0/selectors/0/path",
        "/evidence/0/selectors/0/type",
        "/evidence/0/selectors/0/_sd",
        "/evidence/0/attestors/0/role",
        "/evidence/0/attestors/0/kid",
        "/evidence/0/attestors/0/operator",
        "/evidence/0/attestors/0/tee",
        "/evidence/0/attestors/0/tee/platform",
        "/evidence/0/attestors/0/tee/measurement_hash",
        "/evidence/0/attestors/0/signed_statement_hash",
        "/evidence/1/source/api",
        "/evidence/1/source/api/provider",
        "/evidence/1/source/api/endpoint_id",
        "/policy/id",
        "/policy/version",
        "/policy/policy_hash",
        "/policy/engine_version",
        "/policy/engine_hash",
        "/policy/inputs_hash",
        "/policy/outputs_hash",
        "/decision/outcome",
        "/decision/evaluated_at",
        "/decision/reason_codes/0/code",
        "/decision/reason_codes/0/rule_id",
        "/decision/human_review/available",
        "/decision/human_review/channel",
        "/decision/signature/alg",
        "/decision/signature/kid",
        "/decision/signature/sig",
        "/nullifiers/0/domain",
        "/nullifiers/0/value",
        "/nullifiers/0/set_id",
        "/nullifiers/0/set_version",
        "/nullifiers/0/set_root",
        "/nullifiers/0/proof_kind",
        "/status/status_list",
        "/status/status_list/idx",
        "/status/status_list/uri",
        "/sig_policy/required_algs",
        "/sig_policy/signers",
        "/sig_policy/min_pq_from",
        "/sig_policy/signers/0/alg",
        "/sig_policy/signers/0/kid",
        "/sig_policy/decision_signer/alg",
        "/sig_policy/decision_signer/kid",
        "/sig_policy/decision_signer/operator_id",
        "/sig_policy/decision_signer/required",
    ] {
        let findings = rejected(&without(decision(), pointer));
        assert_eq!(
            findings
                .iter()
                .map(|finding| (finding.code, finding.path.as_str()))
                .collect::<Vec<_>>(),
            [(Code::Schema, pointer)],
            "{pointer}"
        );
    }
}

#[test]
fn every_required_claim_of_an_authorization_is_required() {
    for pointer in [
        "/mandate/mandate_hash",
        "/mandate/jti",
        "/mandate/root_hash",
        "/mandate/kb_jwt_hash",
        "/mandate/nonce",
        "/mandate/use_index",
        "/mandate/consume_leaf",
        "/mandate/consume_leaf/log_id",
        "/mandate/consume_leaf/leaf_hash",
        "/mandate/status_evidence",
        "/mandate/facts_checked/0/policy_hash",
        "/mandate/facts_checked/0/outcome",
        "/mandate/status_evidence/0/mandate_hash",
        "/mandate/status_evidence/0/list_uri",
        "/mandate/status_evidence/0/idx",
        "/mandate/status_evidence/0/token_iat",
        "/mandate/status_evidence/0/fetched_at",
        "/mandate/status_evidence/0/state",
        "/mandate/status_evidence/0/via",
        "/executor/id",
        "/executor/cosign_required",
        "/terms/rulebook_id",
        "/terms/version",
        "/terms/hash",
        "/payee_check/scheme",
        "/payee_check/result",
        "/payee_check/checked_by",
        "/payee_check/checked_at",
        "/prev/jti",
        "/prev/payload_hash",
    ] {
        let findings = rejected(&without(authorization(), pointer));
        assert_eq!(
            findings
                .iter()
                .map(|finding| (finding.code, finding.path.as_str()))
                .collect::<Vec<_>>(),
            [(Code::Schema, pointer)],
            "{pointer}"
        );
    }
}

#[test]
fn a_member_of_the_wrong_type_or_form_is_a_schema_error() {
    let cases: Vec<(&str, Value)> = vec![
        ("/iat", text("1793534400")),
        ("/iat", int(-1)),
        ("/iat", Value::Null),
        ("/exp", Value::Bool(true)),
        ("/nbf", text("0")),
        ("/txn", int(5)),
        ("/txn", text("")),
        ("/region_id", int(1)),
        ("/kind", int(1)),
        ("/profile", int(1)),
        ("/aud", int(1)),
        ("/cnf", raw("{}")),
        ("/cnf", raw("[]")),
        ("/cnf", raw(r#"{"jkt":"x"}"#)),
        ("/cnf", raw(r#"{"jwk":"x"}"#)),
        ("/cnf", raw(&format!(r#"{{"jkt":"{}","jwk":{{}}}}"#, h(1)))),
        ("/crit_claims", text("ext")),
        ("/ext", raw("[]")),
        ("/ext", raw(r#"{"score_band":1}"#)),
        ("/ext", raw(r#"{"com":1}"#)),
        ("/ext", raw(r#"{"Com.Acme.x":1}"#)),
        ("/ext", raw(r#"{"com.acme.":1}"#)),
        ("/_sd", text("x")),
        ("/_sd", raw(r#"["short"]"#)),
        ("/_sd", raw(&format!(r#"["{0}","{0}"]"#, h(2)))),
        ("/evidence", raw("{}")),
        ("/evidence/0", text("x")),
        ("/evidence/0/id", text("ev-1000")),
        ("/evidence/0/id", text("ev-")),
        ("/evidence/0/id", text("EV-1")),
        ("/evidence/0/id", text("x-1")),
        ("/evidence/1/id", text("ev-1")),
        ("/evidence/0/attestation_hash", text("short")),
        ("/evidence/0/transcript_hash", int(1)),
        ("/evidence/0/attestors", raw("[]")),
        ("/evidence/0/attestors/0/kid", text("short")),
        ("/evidence/0/attestors/0/operator", text("")),
        ("/evidence/0/attestors/0/tee/platform", text("")),
        (
            "/evidence/0/attestors/0/tee/measurement_hash",
            text("short"),
        ),
        ("/evidence/0/source/host", text("Portal.Example")),
        ("/evidence/0/source/host", text("portal..example")),
        ("/evidence/0/source/host", text("-portal.example")),
        ("/evidence/0/source/host", text("portal.example.")),
        ("/evidence/0/source/host", text("portal example")),
        ("/evidence/0/source/host", text("")),
        ("/evidence/0/source/sct_hashes", raw(r#"["x"]"#)),
        ("/evidence/0/source/dkim", raw("{}")),
        ("/evidence/0/source/api", raw("{}")),
        ("/evidence/0/observed_at", text("now")),
        ("/evidence/0/selectors", raw("[]")),
        ("/evidence/0/selectors/0/type", text("")),
        ("/evidence/0/selectors/0/type", int(1)),
        ("/evidence/0/selectors/0/_sd", raw("[]")),
        ("/evidence/0/selectors/0/_sd", raw(r#"["short"]"#)),
        ("/policy/id", text("UPPER")),
        ("/policy/id", text("ab")),
        ("/policy/id", text("a b c")),
        ("/policy/version", text("")),
        ("/policy/policy_hash", text("short")),
        ("/policy/engine_version", text("")),
        ("/policy/model", raw("{}")),
        ("/decision/evaluated_at", int(-5)),
        ("/decision/reason_codes", text("x")),
        ("/decision/reason_codes/0/code", text("lower")),
        ("/decision/reason_codes/0/code", text("AB")),
        ("/decision/reason_codes/0/code", text("1ABC")),
        ("/decision/reason_codes/0/code", text("A-B-C")),
        ("/decision/reason_codes/0/rule_id", text("")),
        ("/decision/reason_codes/0/severity", int(1)),
        ("/decision/human_review/available", text("yes")),
        ("/decision/human_review/channel", text("not a uri")),
        ("/decision/signed_by", text("short")),
        ("/decision/signature/sig", text("***")),
        ("/decision/signature/sig", text("")),
        ("/decision/signature/kid", text("short")),
        ("/nullifiers", raw("{}")),
        ("/nullifiers/0/set_version", text("1")),
        ("/nullifiers/0/set_id", text("")),
        ("/nullifiers/0/value", text("short")),
        ("/status/status_list/idx", int(-1)),
        ("/status/status_list/uri", text("http://status.example/a")),
        (
            "/status/status_list/uri",
            text("https://status.example/a#frag"),
        ),
        ("/status", raw("[]")),
        ("/sig_policy/required_algs", raw("[]")),
        ("/sig_policy/required_algs/0", int(1)),
        ("/sig_policy/signers", raw("[]")),
        ("/sig_policy/signers/0/kid", text("short")),
        ("/sig_policy/decision_signer/required", text("true")),
        ("/sig_policy/decision_signer/operator_id", text("")),
        ("/sig_policy/cosigners", raw("{}")),
        ("/sig_policy/issuer_scope", raw("{}")),
        ("/sig_policy/min_pq_from", int(20261101)),
    ];
    for (pointer, bad) in cases {
        let findings = rejected(&with(decision(), pointer, bad.clone()));
        assert!(
            findings
                .iter()
                .any(|finding| finding.code == Code::Schema && finding.path.starts_with(pointer)),
            "{pointer} {bad:?}: {findings:?}"
        );
        assert!(
            findings
                .iter()
                .all(|finding| finding.path.starts_with(pointer)
                    || finding.path == "/_sd"
                    || finding.path.is_empty()),
            "{pointer}: {findings:?}"
        );
    }
}

#[test]
fn the_wrong_type_of_one_member_is_exactly_one_finding() {
    for (pointer, bad) in [
        ("/iat", text("x")),
        ("/region_id", int(1)),
        ("/txn", text("")),
        ("/evidence/0/id", text("ev-1000")),
        ("/evidence/0/attestation_hash", text("short")),
        ("/evidence/0/source/host", text("Portal.Example")),
        ("/evidence/0/selectors/0/_sd", raw("[]")),
        ("/policy/id", text("UPPER")),
        ("/decision/reason_codes/0/code", text("lower")),
        ("/decision/signature/sig", text("***")),
        ("/status/status_list/uri", text("http://status.example/a")),
        ("/sig_policy/min_pq_from", text("2026-13-01")),
    ] {
        let findings = rejected(&with(decision(), pointer, bad));
        assert_eq!(
            findings
                .iter()
                .map(|finding| (finding.code, finding.path.as_str()))
                .collect::<Vec<_>>(),
            [(Code::Schema, pointer)]
        );
    }
}

#[test]
fn the_payload_must_be_an_object() {
    for value in [Value::Null, Value::Bool(true), int(1), text("x"), raw("[]")] {
        only(&value, Code::Schema, "");
    }
}

#[test]
fn r004_a_negative_outcome_needs_a_reason_code() {
    for outcome in ["NOT_MET", "NOT_CHECKABLE"] {
        let base = with(decision(), "/decision/outcome", text(outcome));
        only(
            &without(base.clone(), "/decision/reason_codes"),
            Code::ReasonRequired,
            "/decision/reason_codes",
        );
        only(
            &with(base, "/decision/reason_codes", raw("[]")),
            Code::ReasonRequired,
            "/decision/reason_codes",
        );
    }
    let met = with(decision(), "/decision/outcome", text("MET"));
    assert!(
        parsed(&without(met.clone(), "/decision/reason_codes"))
            .decision
            .reason_codes
            .is_empty()
    );
    assert!(
        parsed(&with(met.clone(), "/decision/reason_codes", raw("[]")))
            .decision
            .reason_codes
            .is_empty()
    );
    assert_eq!(parsed(&met).decision.reason_codes.len(), 1);
}

#[test]
fn r013_a_critical_claim_this_implementation_does_not_understand_is_unsupported() {
    let value = with_added(decision(), "/future_claim", int(1));
    only(
        &with_added(value.clone(), "/crit_claims", raw(r#"["future_claim"]"#)),
        Code::CritUnsupported,
        "/crit_claims/0",
    );
    let second = with_added(value, "/crit_claims", raw(r#"["ext","future_claim"]"#));
    only(&second, Code::CritUnsupported, "/crit_claims/1");
    let unlisted = with_added(decision(), "/future_claim", int(1));
    assert_eq!(parsed(&unlisted).unknown.len(), 1);
}

#[test]
fn a_critical_claim_the_profile_defines_is_understood() {
    for (names, count) in [
        (r#"["ext"]"#, 1),
        (r#"["evidence","decision","sig_policy"]"#, 3),
        (r#"["agent","sub","mandate"]"#, 3),
    ] {
        let value = with_added(decision(), "/crit_claims", raw(names));
        assert_eq!(parsed(&value).crit_claims.len(), count);
    }
}

#[test]
fn the_list_of_critical_claims_must_be_well_formed() {
    for bad in [
        "[]",
        r#"["ext","ext"]"#,
        r#"[""]"#,
        "[1]",
        r#"{"ext":1}"#,
        "null",
    ] {
        let findings = rejected(&with_added(decision(), "/crit_claims", raw(bad)));
        assert_eq!(codes(&findings), [Code::Schema], "{bad}");
        assert!(findings[0].path.starts_with("/crit_claims"), "{bad}");
    }
}

#[test]
fn r037_an_ext_object_with_private_claims_is_valid() {
    let mut value = decision();
    insert(
        &mut value,
        "/ext",
        raw(
            r#"{"com.acme.score_band":"B","io.glemo.execution":{"rail":"a"},"https://acme.example/claim":[1,2],"urn:acme:thing":null}"#,
        ),
    );
    let claims = parsed(&value);
    assert_eq!(claims.ext.len(), 4);
    assert_eq!(claims.ext["com.acme.score_band"], text("B"));
    assert_eq!(claims.ext["io.glemo.execution"], raw(r#"{"rail":"a"}"#));
    assert!(claims.unknown.is_empty());
    let critical = with_added(value, "/crit_claims", raw(r#"["ext"]"#));
    assert_eq!(parsed(&critical).crit_claims, ["ext"]);
}

#[test]
fn ext_private_claim_is_valid() {
    let value = with_added(decision(), "/ext", raw(r#"{"com.acme.score_band":1}"#));
    assert_eq!(parsed(&value).ext["com.acme.score_band"], int(1));
    let outside = with_added(decision(), "/com.acme.score_band", int(1));
    assert_eq!(parsed(&outside).unknown["com.acme.score_band"], int(1));
}

#[test]
fn r022_a_trust_level_the_attestation_mode_cannot_produce_is_inconsistent() {
    only(
        &with(decision(), "/evidence/1/trust_level", text("cryptographic")),
        Code::TrustLevelInconsistent,
        "/evidence/1/trust_level",
    );
}

#[test]
fn the_trust_level_follows_the_table_of_section_2_6_5() {
    let modes = [
        ("two-attestor", [false, true, false]),
        ("proxy", [false, false, true]),
        ("api", [false, false, true]),
        ("dkim", [true, false, true]),
    ];
    let levels = ["cryptographic", "tee-integrity", "operational"];
    for (mode, allowed) in modes {
        for (level, allowed) in levels.into_iter().zip(allowed) {
            let mut value = authorization();
            let evidence = "/evidence/0";
            set(
                &mut value,
                &format!("{evidence}/attestation_mode"),
                text(mode),
            );
            set(&mut value, &format!("{evidence}/trust_level"), text(level));
            match mode {
                "two-attestor" => {
                    set(
                        &mut value,
                        &format!("{evidence}/attestors"),
                        walk(&mut decision(), "/evidence/0/attestors").clone(),
                    );
                    set(
                        &mut value,
                        &format!("{evidence}/source/sct_hashes"),
                        raw("[]"),
                    );
                    remove(&mut value, &format!("{evidence}/source/api"));
                }
                "proxy" => {
                    set(
                        &mut value,
                        &format!("{evidence}/attestors/0/role"),
                        text("proxy"),
                    );
                    remove(&mut value, &format!("{evidence}/source/api"));
                }
                "dkim" => {
                    set(
                        &mut value,
                        &format!("{evidence}/attestors/0/role"),
                        text("dkim-verifier"),
                    );
                    remove(&mut value, &format!("{evidence}/source/api"));
                    insert(
                        &mut value,
                        &format!("{evidence}/source/dkim"),
                        raw(&format!(
                            r#"{{"domain":"mail.example","selector":"s1","key_hash":"{}"}}"#,
                            h(39)
                        )),
                    );
                }
                _ => {}
            }
            let result = Claims::from_value(&value);
            if allowed {
                assert!(result.is_ok(), "{mode} {level}: {result:?}");
            } else {
                let findings = result.expect_err("an impossible combination");
                assert_eq!(
                    findings
                        .iter()
                        .map(|finding| (finding.code, finding.path.as_str()))
                        .collect::<Vec<_>>(),
                    [(Code::TrustLevelInconsistent, "/evidence/0/trust_level")],
                    "{mode} {level}"
                );
            }
        }
    }
}

#[test]
fn r023_a_two_attestor_set_with_two_k_attestors_is_rejected() {
    only(
        &with(decision(), "/evidence/0/attestors/1/role", text("K")),
        Code::AttestorSet,
        "/evidence/0/attestors",
    );
    only(
        &with(decision(), "/evidence/0/attestors/0/role", text("T")),
        Code::AttestorSet,
        "/evidence/0/attestors",
    );
}

#[test]
fn r024_a_two_attestor_set_with_one_operator_is_rejected() {
    only(
        &with(
            decision(),
            "/evidence/0/attestors/1/operator",
            text("operator-a"),
        ),
        Code::AttestorSet,
        "/evidence/0/attestors",
    );
}

#[test]
fn a_two_attestor_set_needs_two_trusted_execution_environments_of_different_platforms() {
    only(
        &with(
            decision(),
            "/evidence/0/attestors/1/tee/platform",
            text("aws-nitro"),
        ),
        Code::AttestorSet,
        "/evidence/0/attestors",
    );
}

#[test]
fn a_two_attestor_set_is_exactly_one_k_and_one_t() {
    let mut three = decision();
    let third = walk(&mut three, "/evidence/0/attestors/1").clone();
    let Value::Array(items) = walk(&mut three, "/evidence/0/attestors") else {
        panic!("an array");
    };
    items.push(third);
    only(&three, Code::AttestorSet, "/evidence/0/attestors");
    let mut one = decision();
    remove(&mut one, "/evidence/0/attestors/1");
    only(&one, Code::AttestorSet, "/evidence/0/attestors");
    let mut proxy = decision();
    set(&mut proxy, "/evidence/0/attestors/1/role", text("proxy"));
    only(&proxy, Code::AttestorSet, "/evidence/0/attestors");
}

#[test]
fn a_single_attestor_mode_names_the_role_of_its_mode() {
    only(
        &with(decision(), "/evidence/1/attestors/0/role", text("K")),
        Code::AttestorSet,
        "/evidence/1/attestors",
    );
    only(
        &with(
            authorization(),
            "/evidence/0/attestors/0/role",
            text("dkim-verifier"),
        ),
        Code::AttestorSet,
        "/evidence/0/attestors",
    );
}

#[test]
fn the_api_and_dkim_source_objects_go_with_their_mode() {
    let dkim = raw(&format!(
        r#"{{"domain":"mail.example","selector":"s1","key_hash":"{}"}}"#,
        h(39)
    ));
    only(
        &with_added(decision(), "/evidence/0/source/dkim", dkim.clone()),
        Code::Schema,
        "/evidence/0/source/dkim",
    );
    only(
        &with_added(
            decision(),
            "/evidence/0/source/api",
            raw(r#"{"provider":"a","endpoint_id":"b"}"#),
        ),
        Code::Schema,
        "/evidence/0/source/api",
    );
    only(
        &with_added(decision(), "/evidence/1/source/dkim", dkim),
        Code::Schema,
        "/evidence/1/source/dkim",
    );
}

#[test]
fn a_platform_of_none_needs_no_measurement() {
    let mut value = decision();
    set(
        &mut value,
        "/evidence/1/attestors/0/tee/platform",
        text("none"),
    );
    remove(&mut value, "/evidence/1/attestors/0/tee/measurement_hash");
    assert!(
        parsed(&value).evidence[1].attestors[0]
            .tee
            .measurement_hash
            .is_none()
    );
}

#[test]
fn an_enumerated_value_that_decides_validity_is_unknown_when_not_listed() {
    let mut cases: Vec<(Value, &str, &str)> = Vec::new();
    for (pointer, bad) in [
        ("/kind", "refund"),
        ("/decision/outcome", "MAYBE"),
        ("/decision/outcome", "met"),
        ("/decision/mode", "issuer-verdict"),
        ("/evidence/0/attestation_mode", "quantum"),
        ("/evidence/0/trust_level", "magic"),
        ("/evidence/0/attestors/0/role", "Z"),
        ("/nullifiers/0/proof_kind", "deleted"),
        ("/sig_policy/issuer_scope/0", "everything"),
    ] {
        cases.push((decision(), pointer, bad));
    }
    for (pointer, bad) in [
        ("/mandate/status_evidence/0/via", "carrier-pigeon"),
        ("/payee_check/result", "perhaps"),
    ] {
        cases.push((authorization(), pointer, bad));
    }
    for (base, pointer, bad) in cases {
        only(&with(base, pointer, text(bad)), Code::EnumUnknown, pointer);
    }
    let mut cosigner = decision();
    set(
        &mut cosigner,
        "/sig_policy/cosigners",
        raw(&format!(
            r#"[{{"alg":"ES256","kid":"{}","role":"notary","required":false}}]"#,
            h(32)
        )),
    );
    only(&cosigner, Code::EnumUnknown, "/sig_policy/cosigners/0/role");
}

#[test]
fn an_enumerated_value_that_only_describes_is_accepted_when_unknown() {
    let mut value = decision();
    set(
        &mut value,
        "/decision/reason_codes/0/severity",
        text("critical"),
    );
    set(&mut value, "/evidence/0/selectors/0/type", text("array"));
    set(
        &mut value,
        "/evidence/0/attestors/0/tee/platform",
        text("riscv-keystone"),
    );
    insert(
        &mut value,
        "/posture",
        raw(&format!(
            r#"{{"risk_state":"extreme","signals_hash":"{}"}}"#,
            h(36)
        )),
    );
    insert(
        &mut value,
        "/delegator",
        raw(&format!(
            r#"{{"type":"service","id":"urn:glemo:sub:{}"}}"#,
            h(35)
        )),
    );
    let claims = parsed(&value);
    assert_eq!(
        claims.decision.reason_codes[0].severity.as_deref(),
        Some("critical")
    );
    assert_eq!(claims.evidence[0].selectors[0].value_type, "array");
    assert_eq!(claims.posture.expect("a posture").risk_state, "extreme");
    assert_eq!(claims.delegator.expect("a delegator").kind, "service");
}

#[test]
fn r038_a_selector_path_outside_the_jsonpath_subset_is_a_schema_error() {
    let pointer = "/evidence/0/selectors/0/path";
    for path in [
        "$.items[*].price",
        "$.*",
        "$..price",
        "$[?(@.price>1)]",
        "$.a[1:2]",
        "$['a']",
        "$[\"a\"]",
        "",
        "a.b",
        ".a",
        "$.",
        "$.a.",
        "$.a b",
        "$.a\n",
        " $.a",
        "$.é",
        "$[]",
        "$[-1]",
        "$[1",
        "$.a[0].",
        "$ .a",
        "$.a,b",
        "$.@a",
        "$.a[0 ]",
        "$.a[1.5]",
    ] {
        only(
            &with(decision(), pointer, text(path)),
            Code::Schema,
            pointer,
        );
    }
}

#[test]
fn a_selector_path_inside_the_jsonpath_subset_is_accepted() {
    let pointer = "/evidence/0/selectors/0/path";
    for path in [
        "$",
        "$.a",
        "$.a.b_c-d",
        "$[0]",
        "$.items[3].name",
        "$.a[0][1]",
        "$.A1",
        "$[007]",
        "$.a-b.c_d.9",
        "$.accounts[12].balances.average_90d",
    ] {
        let claims = parsed(&with(decision(), pointer, text(path)));
        assert_eq!(claims.evidence[0].selectors[0].path, path);
    }
}

#[test]
fn jti_must_be_uuidv7_lowercase() {
    let pointer = "/jti";
    for jti in [
        "019a4d2e-7c1a-7b3e-9f20-3c1d5a7e8b90",
        "01890a5d-ac96-774b-bcce-b302099a8057",
        "019a4d2e-7c1a-7b3e-8f20-3c1d5a7e8b90",
        "019a4d2e-7c1a-7b3e-af20-3c1d5a7e8b90",
        "019a4d2e-7c1a-7b3e-bf20-3c1d5a7e8b90",
    ] {
        assert_eq!(parsed(&with(decision(), pointer, text(jti))).jti, jti);
    }
    for jti in [
        "019A4D2E-7C1A-7B3E-9F20-3C1D5A7E8B90",
        "019a4d2e-7c1a-7b3e-9f20-3c1d5a7e8B90",
        "019a4d2e-7c1a-4b3e-9f20-3c1d5a7e8b90",
        "019a4d2e-7c1a-6b3e-9f20-3c1d5a7e8b90",
        "019a4d2e-7c1a-7b3e-cf20-3c1d5a7e8b90",
        "019a4d2e-7c1a-7b3e-0f20-3c1d5a7e8b90",
        "019a4d2e7c1a7b3e9f203c1d5a7e8b90",
        "019a4d2e-7c1a-7b3e-9f20-3c1d5a7e8b9",
        "019a4d2e-7c1a-7b3e-9f20-3c1d5a7e8b900",
        "019a4d2e-7c1a-7b3e-9f20-3c1d5a7e8b9g",
        "{019a4d2e-7c1a-7b3e-9f20-3c1d5a7e8b90}",
        "urn:uuid:019a4d2e-7c1a-7b3e-9f20-3c1d5a7e8b90",
        "019a4d2e-7c1a-7b3e-9f20-3c1d5a7e8b90\n",
        "019a4d2e_7c1a_7b3e_9f20_3c1d5a7e8b90",
        "",
    ] {
        only(&with(decision(), pointer, text(jti)), Code::Schema, pointer);
    }
    let bad = "019a4d2e-7c1a-4b3e-9f20-3c1d5a7e8b90";
    only(
        &with(authorization(), "/prev/jti", text(bad)),
        Code::Schema,
        "/prev/jti",
    );
    only(
        &with(authorization(), "/mandate/jti", text(bad)),
        Code::Schema,
        "/mandate/jti",
    );
}

#[test]
fn evaluated_at_not_after_iat_plus_skew() {
    let iat = 1_793_534_400;
    let at = |evaluated_at: i64| with(decision(), "/decision/evaluated_at", int(evaluated_at));
    assert_eq!(DEFAULT_MAX_SKEW, 300);
    assert!(Claims::from_value(&at(iat)).is_ok());
    assert!(Claims::from_value(&at(iat - 86_400)).is_ok());
    assert!(Claims::from_value(&at(iat + 300)).is_ok());
    only(&at(iat + 301), Code::Schema, "/decision/evaluated_at");
    assert!(Claims::from_value_with_skew(&at(iat + 1), 0).is_err());
    assert!(Claims::from_value_with_skew(&at(iat), 0).is_ok());
    assert!(Claims::from_value_with_skew(&at(iat + 3600), 3600).is_ok());
    assert!(Claims::from_value_with_skew(&at(iat + 3601), 3600).is_err());
    assert!(Claims::from_value_with_skew(&at(iat + 5), u64::MAX).is_ok());
}

#[test]
fn nbf_is_not_after_iat_plus_skew() {
    let iat = 1_793_534_400;
    let at = |nbf: i64| with_added(decision(), "/nbf", int(nbf));
    assert_eq!(parsed(&at(iat)).nbf, Some(1_793_534_400));
    assert!(Claims::from_value(&at(iat + 300)).is_ok());
    only(&at(iat + 301), Code::Schema, "/nbf");
}

#[test]
fn the_issuer_is_an_https_url_without_query_fragment_or_trailing_slash() {
    for iss in [
        "https://issuer.example",
        "https://issuer.example:8443",
        "https://issuer.example/tenant/a",
        "https://a.b.c.example",
        "https://127.0.0.1",
    ] {
        assert_eq!(parsed(&with(decision(), "/iss", text(iss))).iss, iss);
    }
    for iss in [
        "http://issuer.example",
        "https://Issuer.example",
        "https://issuer.example/",
        "https://issuer.example/tenant/",
        "https://issuer.example?x=1",
        "https://issuer.example/a?x=1",
        "https://issuer.example#f",
        "https://user@issuer.example",
        "https://",
        "https:///x",
        "issuer.example",
        "https://issuer.example/a b",
        "https://-bad.example",
        "https://bad-.example",
        "https://issuer..example",
        "https://issuer.example:99999",
        "https://issuer.example:",
        "https://issuer.example:80a",
        "https://[::1]",
        "https://issuer.example/%zz",
        "https://issuer.example/é",
        "HTTPS://issuer.example",
        "",
    ] {
        only(&with(decision(), "/iss", text(iss)), Code::Schema, "/iss");
    }
}

#[test]
fn the_region_follows_the_pattern_of_section_2_4() {
    for region in [
        "us-east-1",
        "eu-central-1",
        "sa-east-1",
        "xx",
        "ab-c",
        "ap-southeast-2",
    ] {
        assert_eq!(
            parsed(&with(decision(), "/region_id", text(region))).region_id,
            region
        );
    }
    for region in [
        "US-east-1",
        "u",
        "usa",
        "us-",
        "us--east",
        "us_east",
        "-us",
        "us-East",
        "us-east-1 ",
        "us-east-1\n",
        "1s-east",
        "",
    ] {
        only(
            &with(decision(), "/region_id", text(region)),
            Code::Schema,
            "/region_id",
        );
    }
}

#[test]
fn the_audience_is_a_tenant_urn_or_an_https_url() {
    for aud in [
        "urn:glemo:tenant:tenant-a",
        "urn:glemo:tenant:A_b.1~",
        "https://tenant.example",
        "https://t.example/a/",
    ] {
        assert_eq!(
            parsed(&with(decision(), "/aud", text(aud))).aud.as_deref(),
            Some(aud)
        );
    }
    for aud in [
        "urn:glemo:tenant:",
        "tenant-a",
        "urn:glemo:tenant:a b",
        "http://t.example",
        "urn:glemo:tenant:a:b",
        "",
    ] {
        only(&with(decision(), "/aud", text(aud)), Code::Schema, "/aud");
    }
}

#[test]
fn a_hash_is_the_canonical_unpadded_base64url_of_32_bytes() {
    let pointer = "/policy/policy_hash";
    let valid = h(1);
    assert_eq!(
        parsed(&with(decision(), pointer, text(&valid)))
            .policy
            .policy_hash
            .as_bytes(),
        &[1; 32]
    );
    let last = if valid.ends_with('B') { 'C' } else { 'B' };
    let noncanonical = format!("{}{last}", &valid[..valid.len() - 1]);
    let standard = format!("{}+{}", &valid[..20], &valid[21..]);
    let slash = format!("{}/{}", &valid[..20], &valid[21..]);
    for bad in [
        valid[..42].to_string(),
        format!("{valid}A"),
        format!("{valid}="),
        noncanonical,
        standard,
        slash,
        format!(" {valid}"),
        format!("{valid}\n"),
        b64(&[1; 31]),
        b64(&[1; 33]),
        String::new(),
    ] {
        only(
            &with(decision(), pointer, text(&bad)),
            Code::Schema,
            pointer,
        );
    }
}

#[test]
fn the_pseudonym_of_a_subject_is_a_urn_over_a_hash() {
    let good = format!("urn:glemo:sub:{}", h(40));
    assert!(is_pseudonym(&good));
    for bad in [
        "urn:glemo:sub:short".to_string(),
        format!("urn:glemo:sub:{}A", h(40)),
        format!("urn:glemo:tenant:{}", h(40)),
        h(40),
        format!("URN:glemo:sub:{}", h(40)),
        String::new(),
    ] {
        assert!(!is_pseudonym(&bad), "{bad}");
    }
    let mut value = decision();
    insert(&mut value, "/sub", text("urn:glemo:sub:short"));
    only(&value, Code::Schema, "/sub");
}

#[test]
fn the_date_of_min_pq_from_is_a_calendar_full_date() {
    let pointer = "/sig_policy/min_pq_from";
    for date in [
        "2026-11-01",
        "2028-02-29",
        "2000-02-29",
        "0001-01-01",
        "9999-12-31",
        "2026-04-30",
        "2026-12-31",
    ] {
        let claims = parsed(&with(decision(), pointer, text(date)));
        let year: u16 = date[..4].parse().expect("a year");
        let month: u8 = date[5..7].parse().expect("a month");
        let day: u8 = date[8..].parse().expect("a day");
        assert_eq!(
            claims.sig_policy.min_pq_from,
            Date::new(year, month, day).expect("a date")
        );
    }
    for date in [
        "2026-02-29",
        "2100-02-29",
        "2026-13-01",
        "2026-00-10",
        "2026-11-00",
        "2026-11-31",
        "2026-04-31",
        "26-11-01",
        "2026/11/01",
        "2026-1-01",
        "2026-11-1",
        "2026-11-01T00:00:00Z",
        " 2026-11-01",
        "2026-11-01 ",
        "２０２６-11-01",
        "",
    ] {
        only(
            &with(decision(), pointer, text(date)),
            Code::Schema,
            pointer,
        );
    }
    assert!(Date::new(2026, 2, 29).is_none());
    assert!(Date::new(2028, 2, 29).is_some());
    assert!(Date::new(2026, 11, 1) < Date::new(2026, 11, 2));
    assert!(Date::new(2026, 12, 1) > Date::new(2026, 11, 30));
    assert!(Date::new(10_000, 1, 1).is_none());
}

#[test]
fn the_shape_of_the_signature_policy_leaves_enforcement_to_step_4() {
    let mut value = decision();
    remove(&mut value, "/sig_policy/decision_signer");
    remove(&mut value, "/decision/signature");
    remove(&mut value, "/decision/signed_by");
    set(
        &mut value,
        "/sig_policy/issuer_scope",
        raw(r#"["header","evidence","policy","nullifiers","status","sub","aud","decision"]"#),
    );
    set(
        &mut value,
        "/sig_policy/required_algs",
        raw(r#"["EdDSA","ML-DSA-65","ES256"]"#),
    );
    set(&mut value, "/decision/mode", text("issuer_verdict"));
    let claims = parsed(&value);
    assert_eq!(claims.decision.mode, Some(DecisionMode::IssuerVerdict));
    assert_eq!(claims.sig_policy.required_algs.len(), 3);
    assert_eq!(
        claims.sig_policy.issuer_scope.as_ref().map(Vec::len),
        Some(8)
    );
    let mismatch = with(decision(), "/decision/signed_by", text(&h(2)));
    assert_eq!(
        parsed(&mismatch).decision.signed_by.as_deref(),
        Some(h(2).as_str())
    );
    let mut optional = decision();
    set(
        &mut optional,
        "/decision/signature/pq_sig",
        raw(&format!(
            r#"{{"alg":"ML-DSA-65","kid":"{}","sig":"{}"}}"#,
            h(32),
            b64(&[3; 3309])
        )),
    );
    set(
        &mut optional,
        "/sig_policy/decision_signer/pq_alg",
        text("ML-DSA-65"),
    );
    let claims = parsed(&optional);
    let pq = claims
        .decision
        .signature
        .expect("a signature")
        .pq_sig
        .expect("a PQ signature");
    assert_eq!(pq.alg, Alg::MlDsa65);
    assert_eq!(pq.sig.len(), 3309);
    assert_eq!(
        claims.sig_policy.decision_signer.expect("a signer").pq_alg,
        Some(Alg::MlDsa65)
    );
}

#[test]
fn an_algorithm_outside_the_closed_list_is_not_allowed() {
    for alg in [
        "ES384",
        "ES512",
        "RS256",
        "PS256",
        "HS256",
        "none",
        "es256",
        "ML-DSA-65-ES256",
        "",
    ] {
        for pointer in [
            "/sig_policy/signers/0/alg",
            "/sig_policy/required_algs/1",
            "/sig_policy/decision_signer/alg",
            "/decision/signature/alg",
        ] {
            only(
                &with(decision(), pointer, text(alg)),
                Code::AlgNotAllowed,
                pointer,
            );
        }
    }
    for pointer in ["/sig_policy/decision_signer/alg", "/decision/signature/alg"] {
        only(
            &with(decision(), pointer, text("EdDSA")),
            Code::AlgNotAllowed,
            pointer,
        );
    }
    let mut pq = decision();
    set(
        &mut pq,
        "/decision/signature/pq_sig",
        raw(&format!(
            r#"{{"alg":"ES256","kid":"{}","sig":"{}"}}"#,
            h(32),
            b64(&[3; 8])
        )),
    );
    only(&pq, Code::AlgNotAllowed, "/decision/signature/pq_sig/alg");
    let mut declared = decision();
    set(
        &mut declared,
        "/sig_policy/decision_signer/pq_alg",
        text("ES256"),
    );
    only(
        &declared,
        Code::AlgNotAllowed,
        "/sig_policy/decision_signer/pq_alg",
    );
    let mut cosigner = decision();
    set(
        &mut cosigner,
        "/sig_policy/cosigners",
        raw(&format!(
            r#"[{{"alg":"ES384","kid":"{}","role":"bank","required":true}}]"#,
            h(32)
        )),
    );
    only(
        &cosigner,
        Code::AlgNotAllowed,
        "/sig_policy/cosigners/0/alg",
    );
}

#[test]
fn cosigners_are_modelled() {
    let mut value = decision();
    set(
        &mut value,
        "/sig_policy/cosigners",
        raw(&format!(
            r#"[{{"alg":"ES256","kid":"{}","role":"executor","required":true}},
                {{"alg":"EdDSA","kid":"{}","role":"auditor","required":false}}]"#,
            h(32),
            h(33)
        )),
    );
    let claims = parsed(&value);
    assert_eq!(claims.sig_policy.cosigners.len(), 2);
    assert_eq!(claims.sig_policy.cosigners[0].alg, Alg::Es256);
    assert!(claims.sig_policy.cosigners[0].required);
    assert_eq!(claims.sig_policy.cosigners[1].alg, Alg::EdDsa);
    assert!(!claims.sig_policy.cosigners[1].required);
}

#[test]
fn the_mandate_use_index_and_the_consume_leaf_go_together() {
    let invalid_mandate = |mut value: Value| {
        set(&mut value, "/mandate/use_index", int(0));
        remove(&mut value, "/mandate/consume_leaf");
        set(&mut value, "/decision/outcome", text("NOT_MET"));
        set(
            &mut value,
            "/decision/reason_codes",
            raw(r#"[{"code":"MANDATE_INVALID","rule_id":"R-1"}]"#),
        );
        value
    };
    let base = invalid_mandate(authorization());
    let claims = parsed(&base);
    let mandate = claims.mandate.expect("a mandate");
    assert_eq!(mandate.use_index, 0);
    assert!(mandate.consume_leaf.is_none());
    let mut without_evidence = base.clone();
    remove(&mut without_evidence, "/mandate/status_evidence");
    assert!(
        parsed(&without_evidence)
            .mandate
            .expect("a mandate")
            .status_evidence
            .is_empty()
    );

    let mut leaf = base.clone();
    insert(
        &mut leaf,
        "/mandate/consume_leaf",
        raw(&format!(r#"{{"log_id":"log-a","leaf_hash":"{}"}}"#, h(17))),
    );
    only(&leaf, Code::Schema, "/mandate/consume_leaf");
    only(
        &without(authorization(), "/mandate/consume_leaf"),
        Code::Schema,
        "/mandate/consume_leaf",
    );
    let met = with(base.clone(), "/decision/outcome", text("MET"));
    only(&met, Code::Schema, "/mandate/use_index");
    let other = with(
        base,
        "/decision/reason_codes",
        raw(r#"[{"code":"AMOUNT_EXCEEDS_LIMIT","rule_id":"R-1"}]"#),
    );
    only(&other, Code::Schema, "/mandate/use_index");
}

#[test]
fn a_used_mandate_has_status_evidence_for_every_use() {
    only(
        &with(authorization(), "/mandate/status_evidence", raw("[]")),
        Code::Schema,
        "/mandate/status_evidence",
    );
}

#[test]
fn the_root_of_a_mandate_chain_is_the_mandate_itself_or_the_first_ancestor() {
    only(
        &with(authorization(), "/mandate/root_hash", text(&h(2))),
        Code::Schema,
        "/mandate/root_hash",
    );
    let mut chained = with(
        authorization(),
        "/mandate/chain",
        raw(&format!(r#"["{}","{}"]"#, h(2), h(3))),
    );
    only(&chained, Code::Schema, "/mandate/root_hash");
    set(&mut chained, "/mandate/root_hash", text(&h(2)));
    assert_eq!(parsed(&chained).mandate.expect("a mandate").chain.len(), 2);
}

#[test]
fn mandate_evidence_states_are_the_only_ones_a_receipt_may_carry() {
    for state in ["INVALID", "SUSPENDED", "CONSUMED", "valid", ""] {
        only(
            &with(
                authorization(),
                "/mandate/status_evidence/0/state",
                text(state),
            ),
            Code::Schema,
            "/mandate/status_evidence/0/state",
        );
    }
    only(
        &with(
            authorization(),
            "/mandate/facts_checked/0/outcome",
            text("NOT_MET"),
        ),
        Code::Schema,
        "/mandate/facts_checked/0/outcome",
    );
    let ssf = with(
        authorization(),
        "/mandate/status_evidence/0/via",
        text("ssf"),
    );
    assert_eq!(
        parsed(&ssf).mandate.expect("a mandate").status_evidence[0].via,
        StatusVia::Ssf
    );
}

#[test]
fn authorization_objects_follow_their_rules() {
    only(
        &with(
            authorization(),
            "/executor/cosign_required",
            Value::Bool(false),
        ),
        Code::Schema,
        "/executor/cosign_required",
    );
    only(
        &with(authorization(), "/payee_check/result", text("match")),
        Code::Schema,
        "/payee_check/result",
    );
    let mut checked = authorization();
    set(&mut checked, "/payee_check/scheme", text("eu-vop"));
    set(&mut checked, "/payee_check/result", text("close_match"));
    assert_eq!(
        parsed(&checked).payee_check.expect("a check").result,
        PayeeResult::CloseMatch
    );
    let mut sca = authorization();
    insert(
        &mut sca,
        "/sca",
        raw(&format!(
            r#"{{"performed_by":"https://executor.example","method":"passkey","ts":1793541601,"dynamic_linking_hash":"{}"}}"#,
            h(38)
        )),
    );
    let sca = parsed(&sca).sca.expect("an sca");
    assert_eq!(sca.method, "passkey");
    assert!(sca.dynamic_linking_hash.is_some());
}

#[test]
fn the_disclosed_objects_validate_on_their_own() {
    let agent = raw(&format!(
        r#"{{"id":"spiffe://agents.example/bot-7","jkt":"{}"}}"#,
        h(32)
    ));
    let agent = Agent::from_value(&agent).expect("an agent");
    assert_eq!(agent.id, "spiffe://agents.example/bot-7");
    assert!(agent.trust_domain.is_none());
    let findings =
        Agent::from_value(&raw(r#"{"id":"not a uri","jkt":"x"}"#)).expect_err("two errors");
    assert_eq!(
        findings
            .iter()
            .map(|finding| (finding.code, finding.path.as_str()))
            .collect::<Vec<_>>(),
        [(Code::Schema, "/id"), (Code::Schema, "/jkt")]
    );
    let delegator = Delegator::from_value(&raw(&format!(
        r#"{{"type":"user","id":"urn:glemo:sub:{}"}}"#,
        h(35)
    )));
    assert_eq!(delegator.expect("a delegator").kind, "user");
    assert!(Delegator::from_value(&raw(r#"{"type":"user","id":"alice"}"#)).is_err());
    let posture = Posture::from_value(&raw(&format!(
        r#"{{"risk_state":"low","signals_hash":"{}"}}"#,
        h(36)
    )));
    assert_eq!(posture.expect("a posture").risk_state, "low");
    assert!(Posture::from_value(&raw(r#"{"risk_state":"low"}"#)).is_err());
    let detail = raw(&format!(
        r#"{{"ad_index":0,"action":"submit","amount":248500,"currency":"USD","counterparty_id_hash":"{}",
            "location":"https://api.example/v1","cart_hash":"{}","cumulative_after":248500,"count_after":1}}"#,
        h(38),
        h(39)
    ));
    let detail = Authorization::from_value(&detail).expect("an authorization object");
    assert_eq!(detail.amount, 248_500);
    assert_eq!(detail.currency, "USD");
    assert!(detail.cart_hash.is_some());
    for (pointer, bad) in [
        ("/currency", text("usd")),
        ("/currency", text("US")),
        ("/amount", int(-1)),
        ("/amount", text("1")),
        ("/ad_index", int(-1)),
        ("/location", text("not a uri")),
    ] {
        let value = with(
            raw(&format!(
                r#"{{"ad_index":0,"action":"submit","amount":1,"currency":"USD","counterparty_id_hash":"{}",
                    "location":"https://api.example/v1","cumulative_after":1,"count_after":1}}"#,
                h(38)
            )),
            pointer,
            bad,
        );
        let findings = Authorization::from_value(&value).expect_err("a bad member");
        assert_eq!(
            findings
                .iter()
                .map(|finding| (finding.code, finding.path.as_str()))
                .collect::<Vec<_>>(),
            [(Code::Schema, pointer)]
        );
    }
}

#[test]
fn dkim_evidence_is_modelled() {
    let mut value = authorization();
    set(&mut value, "/evidence/0/attestation_mode", text("dkim"));
    set(&mut value, "/evidence/0/trust_level", text("cryptographic"));
    set(
        &mut value,
        "/evidence/0/attestors/0/role",
        text("dkim-verifier"),
    );
    remove(&mut value, "/evidence/0/source/api");
    insert(
        &mut value,
        "/evidence/0/source/dkim",
        raw(&format!(
            r#"{{"domain":"mail.example","selector":"s1","key_hash":"{}"}}"#,
            h(39)
        )),
    );
    let claims = parsed(&value);
    let evidence = &claims.evidence[0];
    assert_eq!(evidence.attestation_mode, AttestationMode::Dkim);
    assert_eq!(evidence.attestors[0].role, AttestorRole::DkimVerifier);
    let dkim = evidence.source.dkim.as_ref().expect("the dkim object");
    assert_eq!(dkim.domain, "mail.example");
    assert_eq!(dkim.selector, "s1");
    assert_eq!(dkim.key_hash.as_bytes(), &[39; 32]);
    assert!(evidence.source.api.is_none());
    for (pointer, bad) in [
        ("/evidence/0/source/dkim/domain", text("Mail.Example")),
        ("/evidence/0/source/dkim/selector", text("")),
        ("/evidence/0/source/dkim/key_hash", text("short")),
    ] {
        only(&with(value.clone(), pointer, bad), Code::Schema, pointer);
    }
}

#[test]
fn the_escrow_and_the_trace_commitment_follow_their_rules() {
    let escrow = |proof: &str, kem: &str| {
        raw(&format!(
            r#"{{"auditor_kid":"{}","hpke":{{"kem":{kem},"kdf":"HKDF-SHA256","aead":"AES-256-GCM","enc":"{}","ct":"{}"}},
                "commits_to":["sub"],"proof":{proof}}}"#,
            h(37),
            b64(&[1; 32]),
            b64(&[2; 8])
        ))
    };
    assert!(
        Claims::from_value(&with_added(decision(), "/escrow", escrow("null", r#""X""#))).is_ok()
    );
    only(
        &with_added(decision(), "/escrow", escrow(r#"{"v":1}"#, r#""X""#)),
        Code::Schema,
        "/escrow/proof",
    );
    only(
        &with_added(decision(), "/escrow", escrow("null", "1")),
        Code::Schema,
        "/escrow/hpke/kem",
    );
    let agent = |alg: &str| {
        raw(&format!(
            r#"{{"id":"spiffe://agents.example/bot-7","jkt":"{}","trace_commitment":{{"alg":"{alg}","commitment":"{}",
                "retained_by":"operator-a","retention_until":1801310400}}}}"#,
            h(32),
            h(34)
        ))
    };
    assert!(Agent::from_value(&agent("sha-256")).is_ok());
    let findings = Agent::from_value(&agent("sha-512")).expect_err("another hash algorithm");
    assert_eq!(codes(&findings), [Code::HashAlg]);
    assert_eq!(findings[0].path, "/trace_commitment/alg");
}

#[test]
fn digests_and_findings_have_a_public_text_form() {
    let digest = Digest::from_base64url(&h(9)).expect("a digest");
    assert_eq!(digest.as_bytes(), &[9; 32]);
    assert_eq!(digest.to_base64url(), h(9));
    assert!(Digest::from_base64url(&b64(&[9; 31])).is_err());
    assert!(Digest::from_base64url(&format!("{}=", h(9))).is_err());
    let finding = rejected(&with(decision(), "/profile", text("glemo-receipt/2.0")))
        .pop()
        .expect("a finding");
    assert_eq!(
        finding.to_string().split(' ').next(),
        Some("E_PROFILE_UNSUPPORTED")
    );
    assert!(finding.to_string().contains("\"/profile\""));
    assert_eq!(Kind::Authorization.as_str(), "authorization");
    assert_eq!(TrustLevel::TeeIntegrity.as_str(), "tee-integrity");
    let date = Date::new(2028, 2, 29).expect("a leap day");
    assert_eq!((date.year(), date.month(), date.day()), (2028, 2, 29));
}

#[test]
fn findings_come_in_the_order_of_the_steps_of_section_3_2() {
    let mut value = with(decision(), "/hash_alg", text("sha-512"));
    set(&mut value, "/region_id", text("Bad"));
    insert(&mut value, "/future_claim", int(1));
    insert(&mut value, "/crit_claims", raw(r#"["future_claim"]"#));
    set(&mut value, "/evidence/1/attestors/0/role", text("Z"));
    remove(&mut value, "/decision/reason_codes");
    set(&mut value, "/decision/evaluated_at", int(1_793_540_000));
    set(&mut value, "/evidence/0/trust_level", text("operational"));
    set(
        &mut value,
        "/evidence/0/attestors/1/operator",
        text("operator-a"),
    );
    let findings = rejected(&value);
    assert_eq!(
        findings
            .iter()
            .map(|finding| (finding.code, finding.path.as_str()))
            .collect::<Vec<_>>(),
        [
            (Code::HashAlg, "/hash_alg"),
            (Code::Schema, "/region_id"),
            (Code::CritUnsupported, "/crit_claims/0"),
            (Code::EnumUnknown, "/evidence/1/attestors/0/role"),
            (Code::ReasonRequired, "/decision/reason_codes"),
            (Code::Schema, "/decision/evaluated_at"),
            (Code::TrustLevelInconsistent, "/evidence/0/trust_level"),
            (Code::AttestorSet, "/evidence/0/attestors"),
        ]
    );
}

#[test]
fn every_problem_is_reported_not_only_the_first() {
    let mut value = decision();
    set(&mut value, "/iat", text("x"));
    set(&mut value, "/txn", text(""));
    set(&mut value, "/evidence/0/id", text("nope"));
    set(&mut value, "/policy/engine_hash", text("short"));
    let findings = rejected(&value);
    assert_eq!(
        findings
            .iter()
            .map(|finding| finding.path.as_str())
            .collect::<Vec<_>>(),
        ["/iat", "/txn", "/evidence/0/id", "/policy/engine_hash"]
    );
}

#[test]
fn the_path_of_a_finding_is_a_json_pointer() {
    let mut value = decision();
    insert(&mut value, "/ext", raw(r#"{"a/b~c":1}"#));
    only(&value, Code::Schema, "/ext/a~1b~0c");
    let nested = with_added(decision(), "/evidence/0/selectors/0/x~y", int(1));
    assert!(Claims::from_value(&nested).is_ok());
}

#[test]
fn a_flood_of_findings_of_one_code_is_capped() {
    let entries = vec!["{}"; 1000].join(",");
    let value = with(decision(), "/evidence", raw(&format!("[{entries}]")));
    let findings = rejected(&value);
    assert_eq!(findings.len(), MAX_FINDINGS_PER_CODE);
    assert!(findings.iter().all(|finding| finding.code == Code::Schema));
    assert_eq!(findings[0].path, "/evidence/0/id");
}

#[test]
fn a_payload_must_be_the_canonical_serialization_of_its_claims() {
    let value = decision();
    let canonical = jcs::to_vec(&value);
    let claims = Claims::from_payload(&canonical).expect("canonical claims");
    assert_eq!(claims, parsed(&value));

    let spaced = String::from_utf8(canonical.clone())
        .expect("UTF-8")
        .replacen(',', ", ", 1);
    for (bytes, code) in [
        (spaced.into_bytes(), Code::Canon),
        (b" {}".to_vec(), Code::Canon),
        (br#"{"iat":1.5}"#.to_vec(), Code::Canon),
        (br#"{"iat":9007199254740992}"#.to_vec(), Code::Canon),
        (br#"{"iat":1,"iat":2}"#.to_vec(), Code::Parse),
        (b"{".to_vec(), Code::Parse),
        (b"".to_vec(), Code::Parse),
        (vec![0xFF, 0xFE], Code::Parse),
        (b"null".to_vec(), Code::Schema),
    ] {
        let findings = Claims::from_payload(&bytes).expect_err("a rejected payload");
        assert_eq!(
            codes(&findings),
            [code],
            "{}",
            String::from_utf8_lossy(&bytes)
        );
        assert_eq!(findings[0].path, "");
    }
}

#[test]
fn the_payload_check_reads_the_claims_with_the_given_skew() {
    let value = with(
        decision(),
        "/decision/evaluated_at",
        int(1_793_534_400 + 1000),
    );
    let bytes = jcs::to_vec(&value);
    assert!(Claims::from_payload(&bytes).is_err());
    assert!(Claims::from_payload_with_skew(&bytes, 1000).is_ok());
}

#[test]
fn claims_nested_to_the_parser_limit_are_kept_and_deeper_ones_are_rejected() {
    let nested = |depth: usize| {
        let leaf = "[".repeat(depth) + &"]".repeat(depth);
        let mut value = decision();
        insert(
            &mut value,
            "/ext",
            raw(&format!(r#"{{"com.acme.deep":{leaf}}}"#)),
        );
        value
    };
    let kept = parsed(&nested(30));
    assert_eq!(kept.ext.len(), 1);
    let findings = rejected(&nested(31));
    assert_eq!(codes(&findings), [Code::Parse]);
    assert_eq!(findings[0].path, "");
}

fn dismantle(value: Value) {
    let mut pending = vec![value];
    while let Some(value) = pending.pop() {
        match value {
            Value::Array(items) => pending.extend(items),
            Value::Object(members) => pending.extend(members.into_values()),
            _ => {}
        }
    }
}

#[test]
fn a_value_built_deeper_than_the_parser_allows_is_rejected_without_recursion() {
    let outcome = thread::Builder::new()
        .stack_size(SMALL_STACK)
        .spawn(|| {
            let mut deep = Value::Null;
            for _ in 0..10_000 {
                deep = Value::Array(vec![deep]);
            }
            let mut value = decision();
            insert(
                &mut value,
                "/ext",
                Value::Object(BTreeMap::from([("com.acme.deep".to_string(), deep)])),
            );
            let result = Claims::from_value(&value);
            dismantle(value);
            result.map(|_| ()).map_err(|findings| codes(&findings))
        })
        .expect("the thread starts")
        .join()
        .expect("validation fits in a small stack");
    assert_eq!(outcome, Err(vec![Code::Parse]));
}

#[test]
fn validation_uses_a_stack_that_does_not_grow_with_the_input() {
    let outcome = thread::Builder::new()
        .stack_size(SMALL_STACK)
        .spawn(|| {
            let mut counts = Vec::new();
            for count in [1, 2000] {
                let entries = vec![raw(&format!(
                    r#"{{"id":"ev-1","attestation_mode":"api","trust_level":"operational","attestation_hash":"{}"}}"#,
                    h(1)
                )); count];
                let value = with(decision(), "/evidence", Value::Array(entries));
                counts.push(Claims::from_value(&value).expect_err("incomplete evidence").len());
            }
            let valid = Claims::from_value(&decision()).is_ok();
            let authorization = Claims::from_value(&authorization()).is_ok();
            (counts, valid, authorization)
        })
        .expect("the thread starts")
        .join()
        .expect("validation fits in a small stack");
    assert_eq!(outcome, (vec![4, MAX_FINDINGS_PER_CODE], true, true));
}

#[test]
fn a_digest_may_appear_only_once_in_the_payload() {
    only(
        &with(
            decision(),
            "/_sd",
            raw(&format!(r#"["{0}","{1}","{0}"]"#, h(2), h(3))),
        ),
        Code::Schema,
        "/_sd/2",
    );
    only(
        &with(
            decision(),
            "/evidence/0/selectors/0/_sd",
            raw(&format!(r#"["{}"]"#, h(2))),
        ),
        Code::Schema,
        "/evidence/0/selectors/0/_sd/0",
    );
    only(
        &with(
            decision(),
            "/evidence/1/selectors/1/_sd",
            raw(&format!(r#"["{}"]"#, h(21))),
        ),
        Code::Schema,
        "/evidence/1/selectors/1/_sd/0",
    );
    let decoys = with(
        decision(),
        "/evidence/0/selectors/0/_sd",
        raw(&format!(r#"["{}","{}"]"#, h(16), h(41))),
    );
    assert_eq!(parsed(&decoys).evidence[0].selectors[0].digests.len(), 2);
}

fn pointers(value: &Value, prefix: &str, out: &mut Vec<String>) {
    out.push(prefix.to_string());
    match value {
        Value::Object(members) => {
            for (name, member) in members {
                pointers(member, &format!("{prefix}/{name}"), out);
            }
        }
        Value::Array(items) => {
            for (index, item) in items.iter().enumerate() {
                pointers(item, &format!("{prefix}/{index}"), out);
            }
        }
        _ => {}
    }
}

fn leaf() -> impl Strategy<Value = Value> {
    prop_oneof![
        Just(Value::Null),
        any::<bool>().prop_map(Value::Bool),
        (-3_i64..=3_000_000_000_000).prop_map(int),
        "[ -~]{0,50}".prop_map(Value::String),
        Just(raw("[]")),
        Just(raw("{}")),
        Just(raw(r#"{"a":[1,{"b":null}]}"#)),
    ]
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(2048))]

    #[test]
    fn a_mutated_receipt_never_panics_and_is_either_accepted_or_explained(
        which in any::<bool>(),
        pick in any::<usize>(),
        replacement in leaf(),
        delete in any::<bool>(),
    ) {
        let mut value = if which { decision() } else { authorization() };
        let mut all = Vec::new();
        pointers(&value, "", &mut all);
        let target = all[pick.rem_euclid(all.len())].clone();
        if target.is_empty() {
            value = replacement;
        } else if delete {
            remove(&mut value, &target);
        } else {
            set(&mut value, &target, replacement);
        }
        match Claims::from_value(&value) {
            Ok(_) => {}
            Err(findings) => {
                prop_assert!(!findings.is_empty());
                prop_assert!(findings.len() <= MAX_FINDINGS_PER_CODE * 16);
                prop_assert!(findings.iter().all(|finding| !finding.code.is_warning()));
                prop_assert!(findings.iter().all(|finding| finding.path.is_empty() || finding.path.starts_with('/')));
            }
        }
    }
}

fn nested_objects(containers: usize) -> Value {
    let mut value = text("leaf");
    for _ in 0..containers {
        let mut members = BTreeMap::new();
        members.insert("a".to_owned(), value);
        value = Value::Object(members);
    }
    value
}

fn nested_arrays(containers: usize) -> Value {
    let mut value = text("leaf");
    for _ in 0..containers {
        value = Value::Array(vec![value]);
    }
    value
}

#[test]
fn the_nesting_limit_is_32_containers_counted_from_the_payload_object() {
    // The payload object and `ext` are two containers; the rest come from the chain.
    for (chain, accepted) in [(29, true), (30, true), (31, false), (32, false)] {
        for value in [nested_objects(chain), nested_arrays(chain)] {
            let mut ext = BTreeMap::new();
            ext.insert("io.example.deep".to_owned(), value);
            let claims = with_added(decision(), "/ext", Value::Object(ext));
            match Claims::from_value(&claims) {
                Ok(_) => assert!(accepted, "a chain of {chain} containers is too deep"),
                Err(findings) => {
                    assert!(
                        !accepted,
                        "a chain of {chain} containers is accepted: {findings:?}"
                    );
                    assert_eq!(codes(&findings), [Code::Parse]);
                }
            }
        }
    }
}

#[test]
fn findings_are_ordered_by_the_clause_and_not_by_the_order_the_claims_are_read() {
    let claims = with(
        with(decision(), "/iss", text("not a url")),
        "/hash_alg",
        text("sha-512"),
    );
    assert_eq!(codes(&rejected(&claims)), [Code::HashAlg, Code::Schema]);

    let claims = with(
        with(decision(), "/crit_claims", raw("[\"io.example.unknown\"]")),
        "/policy",
        text("not a policy"),
    );
    assert_eq!(
        codes(&rejected(&claims)),
        [Code::Schema, Code::CritUnsupported]
    );
}

#[test]
fn an_api_attestation_needs_the_api_member_and_other_modes_forbid_it() {
    let claims = without(authorization(), "/evidence/0/source/api");
    only(&claims, Code::Schema, "/evidence/0/source/api");
    let claims = with_added(
        authorization(),
        "/evidence/0/attestation_mode",
        text("dkim"),
    );
    let findings = rejected(&claims);
    assert!(
        findings
            .iter()
            .any(|finding| finding.path == "/evidence/0/source/api"),
        "{findings:?}"
    );
}
