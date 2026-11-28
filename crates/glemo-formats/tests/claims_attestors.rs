//! The attestor rules of profile sections 2.5.1 and 2.6.5 over every attestation mode, trust level and platform, and
//! the rule that `decision.mode` belongs to decision receipts only. The fixtures are the decision and authorization
//! receipts of the claims tests.

extern crate alloc;

use base64ct::{Base64UrlUnpadded, Encoding};
use glemo_formats::Code;
use glemo_formats::claims::Claims;
use glemo_formats::json::{self, Value};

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

fn with(mut value: Value, pointer: &str, new: Value) -> Value {
    set(&mut value, pointer, new);
    value
}

fn codes(value: &Value) -> Vec<Code> {
    match Claims::from_value(value) {
        Ok(_) => Vec::new(),
        Err(findings) => findings.into_iter().map(|finding| finding.code).collect(),
    }
}

fn attestor(role: &str, operator: &str, platform: &str, n: usize) -> String {
    let measurement = if platform == "none" {
        String::new()
    } else {
        format!(r#","measurement_hash":"{}""#, h(8))
    };
    format!(
        r#"{{"role":"{role}","kid":"{}","operator":"{operator}","tee":{{"platform":"{platform}"{measurement}}},"signed_statement_hash":"{}"}}"#,
        h(n),
        h(n + 1)
    )
}

fn evidence(mode: &str, level: &str, attestors: &[String], source: &str) -> Value {
    raw(&format!(
        r#"{{"id":"ev-1","attestation_mode":"{mode}","trust_level":"{level}","attestation_hash":"{}","attestors":[{}],
            "source":{{"host":"portal.example","cert_chain_hash":"{}","sct_hashes":[]{source}}},"observed_at":1793534322,
            "selectors":[{{"path":"$.a","type":"integer","_sd":["{}"]}}]}}"#,
        h(5),
        attestors.join(","),
        h(13),
        h(16)
    ))
}

#[test]
fn every_mode_level_and_platform_follows_the_table_of_section_2_6_5() {
    let levels = ["cryptographic", "tee-integrity", "operational"];
    let platforms = ["none", "aws-nitro", "gcp-tdx"];
    let dkim = format!(
        r#","dkim":{{"domain":"mail.example","selector":"s","key_hash":"{}"}}"#,
        h(39)
    );
    let mut checked = 0;
    for level in levels {
        for first in platforms {
            for second in platforms {
                let attestors = [
                    attestor("K", "operator-a", first, 7),
                    attestor("T", "operator-b", second, 10),
                ];
                let value = with(
                    decision(),
                    "/evidence/0",
                    evidence("two-attestor", level, &attestors, ""),
                );
                let mut expected = Vec::new();
                if level != "tee-integrity" {
                    expected.push(Code::TrustLevelInconsistent);
                }
                if first == "none" || second == "none" || first == second {
                    expected.push(Code::AttestorSet);
                }
                assert_eq!(
                    codes(&value),
                    expected,
                    "two-attestor {level} {first} {second}"
                );
                checked += 1;
            }
        }
        for (mode, role, source, allowed) in [
            ("proxy", "proxy", "", ["operational"].as_slice()),
            (
                "api",
                "fetcher",
                r#","api":{"provider":"provider-a","endpoint_id":"e"}"#,
                ["operational"].as_slice(),
            ),
            (
                "dkim",
                "dkim-verifier",
                dkim.as_str(),
                ["cryptographic", "operational"].as_slice(),
            ),
        ] {
            for platform in platforms {
                let attestors = [attestor(role, "operator-a", platform, 7)];
                let value = with(
                    decision(),
                    "/evidence/0",
                    evidence(mode, level, &attestors, source),
                );
                let expected: Vec<Code> = if allowed.contains(&level) {
                    Vec::new()
                } else {
                    vec![Code::TrustLevelInconsistent]
                };
                assert_eq!(codes(&value), expected, "{mode} {level} {platform}");
                checked += 1;
            }
        }
    }
    assert_eq!(checked, 3 * (9 + 9));
}

#[test]
fn a_two_attestor_set_never_has_an_attestor_outside_a_trusted_execution_environment() {
    for (first, second) in [("none", "gcp-tdx"), ("aws-nitro", "none"), ("none", "none")] {
        let attestors = [
            attestor("K", "operator-a", first, 7),
            attestor("T", "operator-b", second, 10),
        ];
        let value = with(
            decision(),
            "/evidence/0",
            evidence("two-attestor", "tee-integrity", &attestors, ""),
        );
        match Claims::from_value(&value) {
            Ok(_) => panic!("{first} {second} was accepted"),
            Err(findings) => {
                assert_eq!(findings.len(), 1);
                assert_eq!(findings[0].code, Code::AttestorSet);
                assert_eq!(findings[0].path, "/evidence/0/attestors");
            }
        }
    }
}

#[test]
fn decision_mode_belongs_to_decision_receipts_only() {
    for mode in [
        text("client_runtime"),
        text("evidence"),
        text("issuer_verdict"),
        text("anything"),
        Value::Null,
    ] {
        let findings = match Claims::from_value(&with(authorization(), "/decision/mode", mode)) {
            Ok(_) => panic!("the mode was accepted"),
            Err(findings) => findings,
        };
        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].code, Code::Schema);
        assert_eq!(findings[0].path, "/decision/mode");
    }
    assert!(Claims::from_value(&authorization()).is_ok());
    let mut missing = decision();
    let Value::Object(members) = &mut missing else {
        panic!("an object");
    };
    let Some(Value::Object(inner)) = members.get_mut("decision") else {
        panic!("a decision");
    };
    inner.remove("mode");
    assert_eq!(codes(&missing), [Code::Schema]);
}

#[test]
fn decision_signer_members_belong_to_decision_receipts_only() {
    let signature = raw(&format!(
        r#"{{"alg":"ES256","kid":"{}","sig":"{}"}}"#,
        h(27),
        b64(&[0xAB; 64])
    ));
    for (name, value) in [
        ("signed_by", text(&h(27))),
        ("signature", signature),
        ("signed_by", Value::Null),
        ("signature", Value::Null),
    ] {
        let pointer = format!("/decision/{name}");
        let findings = match Claims::from_value(&with(authorization(), &pointer, value)) {
            Ok(_) => panic!("{name} was accepted in an authorization receipt"),
            Err(findings) => findings,
        };
        assert_eq!(findings.len(), 1, "{name}: {findings:?}");
        assert_eq!(findings[0].code, Code::Schema, "{name}");
        assert_eq!(findings[0].path, pointer);
    }
    assert!(Claims::from_value(&decision()).is_ok());
}

#[test]
fn a_decision_signer_belongs_to_decision_receipts_only() {
    let signer = raw(&format!(
        r#"{{"alg":"ES256","kid":"{}","operator_id":"tenant-a","required":true}}"#,
        h(27)
    ));
    let findings = match Claims::from_value(&with(
        authorization(),
        "/sig_policy/decision_signer",
        signer,
    )) {
        Ok(_) => panic!("a decision signer was accepted in an authorization receipt"),
        Err(findings) => findings,
    };
    assert_eq!(findings.len(), 1, "{findings:?}");
    assert_eq!(findings[0].code, Code::Schema);
    assert_eq!(findings[0].path, "/sig_policy/decision_signer");
}

#[test]
fn a_dkim_attestation_needs_the_dkim_member() {
    let dkim = format!(
        r#","dkim":{{"domain":"mail.example","selector":"s","key_hash":"{}"}}"#,
        h(39)
    );
    let verifier = [attestor("dkim-verifier", "operator-a", "none", 7)];
    let complete = with(
        decision(),
        "/evidence/0",
        evidence("dkim", "cryptographic", &verifier, &dkim),
    );
    assert_eq!(codes(&complete), []);
    let missing = with(
        decision(),
        "/evidence/0",
        evidence("dkim", "cryptographic", &verifier, ""),
    );
    let findings = Claims::from_value(&missing).expect_err("no dkim member");
    assert_eq!(
        findings
            .iter()
            .map(|finding| (finding.code, finding.path.as_str()))
            .collect::<Vec<_>>(),
        [(Code::Schema, "/evidence/0/source/dkim")]
    );
}
