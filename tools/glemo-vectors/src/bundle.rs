//! Trust bundles: a payload that follows profile section 3.3.2, signed by both root keys of a generation.

use crate::keys::{Signer, b64};
use glemo_formats::jcs;
use glemo_formats::json;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};

pub(crate) const TYP: &str = "glemo-trust-bundle+jwt";
pub(crate) const LIFETIME: u64 = 90 * 24 * 60 * 60;

/// The JCS bytes of `value`, the form in which a payload is signed.
pub(crate) fn canonical(value: &Value) -> Vec<u8> {
    let bytes = serde_json::to_vec(value).expect("serializable");
    jcs::to_vec(&json::parse(&bytes).expect("the value is valid receipt JSON"))
}

/// The two root keys of a generation: ES256 and ML-DSA-65.
pub(crate) struct Roots {
    pub(crate) es256: Signer,
    pub(crate) ml_dsa: Signer,
}

impl Roots {
    pub(crate) fn new(generation: &str) -> Self {
        Self {
            es256: Signer::es256(&format!("root/{generation}/es256")),
            ml_dsa: Signer::ml_dsa(&format!("root/{generation}/ml-dsa-65")),
        }
    }

    fn keys(&self) -> Value {
        json!([self.es256.root(), self.ml_dsa.root()])
    }
}

/// A protected header and the key that signs under it. Vectors forge headers by setting `alg`, `kid` or `typ`
/// independently of the signer.
pub(crate) struct Sig<'a> {
    pub(crate) alg: String,
    pub(crate) kid: String,
    pub(crate) typ: String,
    pub(crate) signer: &'a Signer,
}

impl<'a> Sig<'a> {
    pub(crate) fn honest(signer: &'a Signer) -> Self {
        Self {
            alg: signer.alg.to_owned(),
            kid: signer.kid.clone(),
            typ: TYP.to_owned(),
            signer,
        }
    }
}

/// The JWS General object of `payload` with one signature per entry of `signatures`.
pub(crate) fn envelope(payload: &Value, signatures: &[Sig<'_>]) -> Vec<u8> {
    let payload = b64(&canonical(payload));
    let entries: Vec<Value> = signatures
        .iter()
        .map(|sig| {
            let protected = b64(&canonical(
                &json!({"alg": sig.alg, "kid": sig.kid, "typ": sig.typ}),
            ));
            let signature = sig.signer.sign(format!("{protected}.{payload}").as_bytes());
            json!({"protected": protected, "signature": b64(&signature)})
        })
        .collect();
    serde_json::to_vec(&json!({"payload": payload, "signatures": entries})).expect("serializable")
}

/// The bundle of `payload` signed by both root keys of `roots`.
pub(crate) fn signed(payload: &Value, roots: &Roots) -> Vec<u8> {
    envelope(
        payload,
        &[Sig::honest(&roots.es256), Sig::honest(&roots.ml_dsa)],
    )
}

/// The `SHA-256` of the canonical payload, which is the hash a pin carries.
pub(crate) fn payload_hash(payload: &Value) -> [u8; 32] {
    Sha256::digest(canonical(payload)).into()
}

/// A complete payload that follows profile section 3.3.2, with `roots` as `root_keys` and every key valid from
/// `iat - 1 day` to `iat + 365 days`.
pub(crate) fn payload(version: u64, iat: u64, roots: &Roots) -> Value {
    payload_valid_between(version, iat, roots, iat - 86_400, iat + 365 * 86_400)
}

/// As [`payload`], with every key valid from `nbf` to `exp`.
pub(crate) fn payload_valid_between(
    version: u64,
    iat: u64,
    roots: &Roots,
    nbf: u64,
    exp: u64,
) -> Value {
    let issuer = [
        Signer::es256("issuer/es256"),
        Signer::ml_dsa("issuer/ml-dsa-65"),
    ];
    let log = [Signer::es256("log/es256"), Signer::ml_dsa("log/ml-dsa-65")];
    let status = [
        Signer::es256("status/es256"),
        Signer::ml_dsa("status/ml-dsa-65"),
    ];
    let witness_a = Signer::es256("witness/bank-a");
    let witness_b = Signer::es256("witness/auditor-b");
    let witness_c = Signer::es256("witness/glemo-eu");
    let attestor_k = Signer::es256("attestor/k");
    let attestor_t = Signer::es256("attestor/t");
    let decider = Signer::es256("decider/bank-a");
    json!({
        "profile": "glemo-trust-bundle/1.0",
        "version": version,
        "iat": iat,
        "exp": iat + LIFETIME,
        "root_keys": roots.keys(),
        "issuers": [{
            "iss": "https://issuer.glemo.io",
            "keys": issuer.iter().map(|key| key.entry(nbf, exp)).collect::<Vec<_>>()
        }],
        "logs": [{
            "log_id": "glemo-log-us-east-1-2026",
            "origin": "log.glemo.io/us-east-1",
            "keys": log.iter().map(|key| key.entry(nbf, exp)).collect::<Vec<_>>(),
            "max_merge_delay": 600,
            "checkpoint_interval": 60
        }],
        "witnesses": [
            {"id": "witness-bank-a", "keys": [witness_a.entry(nbf, exp)]},
            {"id": "witness-auditor-b", "keys": [witness_b.entry(nbf, exp)]},
            {"id": "witness-glemo-eu", "keys": [witness_c.entry(nbf, exp)]}
        ],
        "witness_policy": {
            "threshold": 2,
            "of": ["witness-bank-a", "witness-auditor-b", "witness-glemo-eu"]
        },
        "attestors": [
            attestor(&attestor_k, "K", "glemo", "aws-nitro", nbf, exp),
            attestor(&attestor_t, "T", "neutral-auditor", "gcp-tdx", nbf, exp)
        ],
        "status_list_issuers": [{
            "iss": "https://status.glemo.io",
            "uri_prefix": "https://status.glemo.io/receipts/",
            "keys": status.iter().map(|key| key.entry(nbf, exp)).collect::<Vec<_>>()
        }],
        "verifier_releases": [{
            "version": "0.1.0",
            "artifact_hashes": {
                "glemo-verify-0.1.0-x86_64-unknown-linux-gnu": b64(&Sha256::digest(b"linux")),
                "glemo_verify_wasm_bg.wasm": b64(&Sha256::digest(b"wasm"))
            }
        }],
        "deciders": [{
            "operator_id": "operator-bank-a",
            "keys": [decider.entry(nbf, exp)]
        }]
    })
}

fn attestor(key: &Signer, role: &str, operator: &str, platform: &str, nbf: u64, exp: u64) -> Value {
    let mut entry = key.entry(nbf, exp);
    entry["role"] = role.into();
    entry["operator"] = operator.into();
    entry["tee"] = json!({
        "platform": platform,
        "measurement_hash": measurement_hash(operator, platform)
    });
    entry
}

/// The measurement hash the bundle registers for an attestor key of `operator` on `platform`.
pub(crate) fn measurement_hash(operator: &str, platform: &str) -> String {
    b64(&Sha256::digest(format!("{operator}/{platform}").as_bytes()))
}
