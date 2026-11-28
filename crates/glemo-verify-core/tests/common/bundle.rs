//! Trust bundles for the tests: fixed public seeds, real ES256 and ML-DSA-65 signatures, deterministic output.

use super::{b64, to_value};
use glemo_formats::jcs;
use ml_dsa::{Keypair, MlDsa65, SigningKey as MlDsaSigningKey};
use p256::ecdsa::SigningKey as EcSigningKey;
use p256::ecdsa::signature::Signer as _;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};

pub(crate) const TYP: &str = "glemo-trust-bundle+jwt";
pub(crate) const LIFETIME: u64 = 90 * 24 * 60 * 60;
pub(crate) const CURRENT_VERSION: u64 = 17;
pub(crate) const CURRENT_IAT: u64 = 1_793_000_000;
pub(crate) const CANDIDATE_IAT: u64 = 1_795_000_000;
pub(crate) const NOW: u64 = 1_795_700_000;

enum Secret {
    Es256(Box<EcSigningKey>),
    MlDsa65(Box<MlDsaSigningKey<MlDsa65>>),
}

/// A signing key derived from a public seed: `SHA-256(label)`.
pub(crate) struct Signer {
    secret: Secret,
    pub(crate) alg: &'static str,
    pub(crate) kid: String,
    pub(crate) jwk: Value,
}

fn seed(label: &str) -> [u8; 32] {
    Sha256::digest(format!("glemo-test-seed/{label}").as_bytes()).into()
}

impl Signer {
    pub(crate) fn es256(label: &str) -> Self {
        let key = EcSigningKey::from_slice(&seed(label)).expect("a valid scalar");
        let point = key.verifying_key().to_sec1_point(false);
        let point = point.as_bytes();
        let (x, y) = (b64(&point[1..33]), b64(&point[33..65]));
        let canonical = format!(r#"{{"crv":"P-256","kty":"EC","x":"{x}","y":"{y}"}}"#);
        Self {
            secret: Secret::Es256(Box::new(key)),
            alg: "ES256",
            kid: b64(&Sha256::digest(canonical.as_bytes())),
            jwk: json!({"kty": "EC", "alg": "ES256", "crv": "P-256", "x": x, "y": y}),
        }
    }

    pub(crate) fn ml_dsa(label: &str) -> Self {
        let key = MlDsaSigningKey::<MlDsa65>::from_seed(&seed(label).into());
        let public = b64(key.verifying_key().encode().as_slice());
        let canonical = format!(r#"{{"alg":"ML-DSA-65","kty":"AKP","pub":"{public}"}}"#);
        Self {
            secret: Secret::MlDsa65(Box::new(key)),
            alg: "ML-DSA-65",
            kid: b64(&Sha256::digest(canonical.as_bytes())),
            jwk: json!({"kty": "AKP", "alg": "ML-DSA-65", "pub": public}),
        }
    }

    /// The signature over `input`: `r || s` with a low `s` for ES256, the pure ML-DSA-65 signature otherwise.
    pub(crate) fn sign(&self, input: &[u8]) -> Vec<u8> {
        match &self.secret {
            Secret::Es256(key) => {
                let signature: p256::ecdsa::Signature = key.sign(input);
                signature.normalize_s().to_bytes().to_vec()
            }
            Secret::MlDsa65(key) => key
                .expanded_key()
                .sign_deterministic(input, &[])
                .expect("an empty context is valid")
                .encode()
                .to_vec(),
        }
    }

    /// `{kid, alg, jwk}`, the form of a root key.
    pub(crate) fn root(&self) -> Value {
        json!({"kid": self.kid, "alg": self.alg, "jwk": self.jwk})
    }

    /// A key entry valid from `nbf` to `exp`.
    pub(crate) fn entry(&self, nbf: u64, exp: u64) -> Value {
        let mut entry = self.root();
        entry["nbf"] = nbf.into();
        entry["exp"] = exp.into();
        entry["revoked_at"] = Value::Null;
        entry["key_leaf_hash"] = b64(&Sha256::digest(self.kid.as_bytes())).into();
        entry
    }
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

    pub(crate) fn keys(&self) -> Value {
        json!([self.es256.root(), self.ml_dsa.root()])
    }
}

/// A protected header and the key that signs under it. Tests forge headers by setting `alg`, `kid` or `typ`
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

/// The JCS bytes of `value`, the form in which a bundle payload is signed.
pub(crate) fn canonical(value: &Value) -> Vec<u8> {
    jcs::to_vec(&to_value(value))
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

/// A complete payload that follows profile section 3.3.2, with `roots` as `root_keys`.
pub(crate) fn payload(version: u64, iat: u64, roots: &Roots) -> Value {
    let (nbf, exp) = (iat - 86_400, iat + 365 * 86_400);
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
        "measurement_hash": b64(&Sha256::digest(format!("{operator}/{platform}").as_bytes()))
    });
    entry
}

/// The standard held bundle, version 17, signed by the generation `a` roots.
pub(crate) fn current() -> (Value, Vec<u8>) {
    let roots = Roots::new("a");
    let payload = payload(CURRENT_VERSION, CURRENT_IAT, &roots);
    let bytes = signed(&payload, &roots);
    (payload, bytes)
}
