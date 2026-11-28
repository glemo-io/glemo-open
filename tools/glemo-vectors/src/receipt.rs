//! Receipts: the JWS General object of profile section 2.1, signed as section 3.1.1 says.
//!
//! A [`Receipt`] holds the claims and one plan per signature. Vectors edit the claims or the plans and then
//! [`Receipt::seal`] it, so a receipt that is meant to fail exactly one check still carries signatures that verify over
//! what it says.

use crate::bundle::canonical;
use crate::keys::{Signer, b64, with_high_s};
use serde_json::{Map, Value, json};
use sha2::{Digest, Sha256};

pub(crate) const RECEIPT_TYP: &str = "glemo-receipt+jwt";
pub(crate) const RECEIPT_CTY: &str = "glemo-receipt-claims+json";
const DECISION_TYP: &str = "glemo-decision+jwt";

/// What the decider's signature in `decision.signature` is.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum DecisionSignature {
    /// Valid over the decision as the claims say it.
    Honest,
    /// Left out of the decision.
    Absent,
    /// Well-formed and low-S, but over another message.
    OverAnotherMessage,
    /// Valid, with a `pq_sig` by the post-quantum decider key that is well-formed but over another message.
    #[cfg(test)]
    PostQuantumOverAnotherMessage,
}

/// What the bytes of a receipt signature are.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum Bytes {
    /// The signature over the signing input of its own header and the payload.
    Honest,
    /// A signature by the same key over another message: well-formed, in range, low-S for ES256, and invalid.
    OverAnotherMessage,
    /// The valid ES256 signature `(r, n - s)`.
    HighS,
}

/// One signature of a receipt: the protected header it carries and the key that really signs.
pub(crate) struct SigPlan<'k> {
    pub(crate) header: Map<String, Value>,
    pub(crate) signer: &'k Signer,
    pub(crate) bytes: Bytes,
}

impl<'k> SigPlan<'k> {
    /// The signature of `signer` under a header that names that signer, as an issuer produces it.
    pub(crate) fn new(signer: &'k Signer) -> Self {
        let mut header = Map::new();
        header.insert("alg".into(), signer.alg.into());
        header.insert("cty".into(), RECEIPT_CTY.into());
        header.insert("kid".into(), signer.kid.clone().into());
        header.insert("typ".into(), RECEIPT_TYP.into());
        Self {
            header,
            signer,
            bytes: Bytes::Honest,
        }
    }

    pub(crate) fn set(mut self, name: &str, value: impl Into<Value>) -> Self {
        self.header.insert(name.to_owned(), value.into());
        self
    }

    pub(crate) fn with_bytes(mut self, bytes: Bytes) -> Self {
        self.bytes = bytes;
        self
    }
}

/// A receipt that is not sealed yet.
pub(crate) struct Receipt<'k> {
    pub(crate) claims: Value,
    pub(crate) disclosures: Vec<String>,
    pub(crate) decider: Option<&'k Signer>,
    /// The post-quantum key of the decider, which adds a `pq_sig` to `decision.signature`.
    pub(crate) decider_pq: Option<&'k Signer>,
    pub(crate) decision_signature: DecisionSignature,
    pub(crate) signatures: Vec<SigPlan<'k>>,
    pub(crate) padding: usize,
}

/// `JCS(value)`.
fn jcs(value: &Value) -> Vec<u8> {
    canonical(value)
}

/// `SHA-256(JCS(evidence))`, the `evidence_hash` of a decision input.
pub(crate) fn evidence_hash(claims: &Value) -> String {
    b64(&Sha256::digest(jcs(&claims["evidence"])))
}

impl Receipt<'_> {
    fn sign_decision(&mut self) {
        let Some(decider) = self.decider else { return };
        let Some(decision) = self.claims.get_mut("decision") else {
            return;
        };
        if let Some(object) = decision.as_object_mut() {
            object.remove("signature");
        }
        if self.decision_signature == DecisionSignature::Absent {
            return;
        }
        let decision = self.claims["decision"].clone();
        let input = json!({
            "jti": self.claims["jti"],
            "policy_hash": self.claims["policy"]["policy_hash"],
            "evidence_hash": evidence_hash(&self.claims),
            "decision": decision,
        });
        let header = json!({"alg": decider.alg, "kid": decider.kid, "typ": DECISION_TYP});
        let signing_input = format!("{}.{}", b64(&jcs(&header)), b64(&jcs(&input)));
        let message = match self.decision_signature {
            DecisionSignature::OverAnotherMessage => b"another decision".to_vec(),
            _ => signing_input.into_bytes(),
        };
        let signature = decider.sign(&message);
        self.claims["decision"]["signature"] =
            json!({"alg": decider.alg, "kid": decider.kid, "sig": b64(&signature)});
        if let Some(pq) = self.decider_pq {
            let header = json!({"alg": pq.alg, "kid": pq.kid, "typ": DECISION_TYP});
            let pq_input = format!("{}.{}", b64(&jcs(&header)), b64(&jcs(&input)));
            #[cfg(test)]
            let pq_message = match self.decision_signature {
                DecisionSignature::PostQuantumOverAnotherMessage => b"another decision".to_vec(),
                _ => pq_input.into_bytes(),
            };
            #[cfg(not(test))]
            let pq_message = pq_input.into_bytes();
            self.claims["decision"]["signature"]["pq_sig"] =
                json!({"alg": pq.alg, "kid": pq.kid, "sig": b64(&pq.sign(&pq_message))});
        }
    }

    /// The JSON bytes of the receipt: the payload is the JCS form of the claims and every signature is made now.
    pub(crate) fn seal(mut self) -> Vec<u8> {
        self.sign_decision();
        let payload = b64(&jcs(&self.claims));
        let mut entries = Vec::new();
        for (index, plan) in self.signatures.iter().enumerate() {
            let protected = b64(&jcs(&Value::Object(plan.header.clone())));
            let input = format!("{protected}.{payload}");
            let message = match plan.bytes {
                Bytes::OverAnotherMessage => b"another message".to_vec(),
                _ => input.into_bytes(),
            };
            let mut signature = plan.signer.sign(&message);
            if plan.bytes == Bytes::HighS {
                signature = with_high_s(&signature);
            }
            let mut entry = json!({"protected": protected, "signature": b64(&signature)});
            if index == 0 {
                let mut header = Map::new();
                if !self.disclosures.is_empty() {
                    header.insert("disclosures".into(), self.disclosures.clone().into());
                }
                if self.padding > 0 {
                    header.insert("padding".into(), "A".repeat(self.padding).into());
                }
                if !header.is_empty() {
                    entry["header"] = Value::Object(header);
                }
            }
            entries.push(entry);
        }
        serde_json::to_vec(&json!({"payload": payload, "signatures": entries}))
            .expect("serializable")
    }
}

/// `SHA-256` of `bytes`, base64url.
pub(crate) fn hash_b64(bytes: &[u8]) -> String {
    b64(&Sha256::digest(bytes))
}

/// An opaque 32-byte value of the fixtures: the hash of a label, so that two runs agree.
pub(crate) fn opaque(label: &str) -> String {
    hash_b64(format!("glemo-test-value/{label}").as_bytes())
}

/// A disclosure `[salt, name, value]` or `[salt, value]` as RFC 9901 writes it, and its digest.
pub(crate) struct Disclosure {
    pub(crate) encoded: String,
    pub(crate) digest: String,
}

impl Disclosure {
    pub(crate) fn new(label: &str, name: Option<&str>, value: &Value) -> Self {
        let salt = b64(&Sha256::digest(format!("glemo-test-salt/{label}").as_bytes())[..16]);
        let array = match name {
            Some(name) => json!([salt, name, value]),
            None => json!([salt, value]),
        };
        let encoded = b64(serde_json::to_string(&array)
            .expect("serializable")
            .as_bytes());
        let digest = hash_b64(encoded.as_bytes());
        Self { encoded, digest }
    }
}

/// `"urn:glemo:sub:" || b64url(SHA-256(CBOR_det(["glemo/sub/v1", tenant_id, subject_id, salt_256])))`, profile
/// section 2.4.
pub(crate) fn pseudonym(tenant_id: &str, subject_id: &str, label: &str) -> String {
    fn text(out: &mut Vec<u8>, major: u8, bytes: &[u8]) {
        let length = u8::try_from(bytes.len()).expect("a short item");
        assert!(length < 24, "{length}");
        out.push(major << 5 | length);
        out.extend_from_slice(bytes);
    }
    fn long(out: &mut Vec<u8>, major: u8, bytes: &[u8]) {
        out.push(major << 5 | 24);
        out.push(u8::try_from(bytes.len()).expect("a short item"));
        out.extend_from_slice(bytes);
    }
    let salt = Sha256::digest(format!("glemo-test-salt-256/{label}").as_bytes());
    let mut cbor = vec![0x84];
    for item in ["glemo/sub/v1", tenant_id, subject_id] {
        if item.len() < 24 {
            text(&mut cbor, 3, item.as_bytes());
        } else {
            long(&mut cbor, 3, item.as_bytes());
        }
    }
    long(&mut cbor, 2, &salt);
    format!("urn:glemo:sub:{}", b64(&Sha256::digest(&cbor)))
}
