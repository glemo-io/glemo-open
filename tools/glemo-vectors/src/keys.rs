//! Test signing keys derived from public seeds.
//!
//! The seed of a key is `SHA-256("glemo-test-seed/" || label)`. For ES256 and ES384 it is the private scalar, big-endian
//! and left-padded with zeros to the size of the curve; for ML-DSA-65 it is the seed `xi` of FIPS 204. ES256 and ES384
//! sign with RFC 6979 and ML-DSA-65 signs in its deterministic variant, so a key and a message always give the same
//! signature.

use base64ct::{Base64UrlUnpadded, Encoding};
use ml_dsa::{Keypair, MlDsa65, SigningKey as MlDsaSigningKey};
use p256::ecdsa::SigningKey as Es256Key;
use p256::ecdsa::signature::Signer as _;
use p384::ecdsa::SigningKey as Es384Key;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::cell::RefCell;
use std::collections::BTreeMap;

pub(crate) fn b64(bytes: &[u8]) -> String {
    Base64UrlUnpadded::encode_string(bytes)
}

pub(crate) fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

enum Secret {
    Es256(Box<Es256Key>),
    Es384(Box<Es384Key>),
    MlDsa65(Box<MlDsaSigningKey<MlDsa65>>),
}

/// A key that was used while the corpus was built, as it is published in `keys/seeds.json`.
#[derive(Clone)]
pub(crate) struct Published {
    pub(crate) label: String,
    pub(crate) alg: &'static str,
    pub(crate) seed: [u8; 32],
    pub(crate) kid: String,
    pub(crate) jwk: Value,
}

thread_local! {
    static USED: RefCell<BTreeMap<String, Published>> = const { RefCell::new(BTreeMap::new()) };
}

/// Forgets the keys recorded so far; the corpus builder calls it first.
pub(crate) fn reset_used() {
    USED.with(|used| used.borrow_mut().clear());
}

/// The keys used since the last [`reset_used`], by label.
pub(crate) fn used() -> Vec<Published> {
    USED.with(|used| used.borrow().values().cloned().collect())
}

/// A signing key with its public JWK and RFC 7638 thumbprint.
pub(crate) struct Signer {
    secret: Secret,
    pub(crate) alg: &'static str,
    pub(crate) kid: String,
    pub(crate) jwk: Value,
}

pub(crate) fn seed(label: &str) -> [u8; 32] {
    Sha256::digest(format!("glemo-test-seed/{label}").as_bytes()).into()
}

fn thumbprint(canonical: &str) -> String {
    b64(&Sha256::digest(canonical.as_bytes()))
}

fn pad(seed: &[u8; 32], size: usize) -> Vec<u8> {
    let mut scalar = vec![0u8; size - 32];
    scalar.extend_from_slice(seed);
    scalar
}

impl Signer {
    fn record(self, label: &str, seed: [u8; 32]) -> Self {
        let published = Published {
            label: label.to_owned(),
            alg: self.alg,
            seed,
            kid: self.kid.clone(),
            jwk: self.jwk.clone(),
        };
        USED.with(|used| used.borrow_mut().insert(label.to_owned(), published));
        self
    }

    pub(crate) fn es256(label: &str) -> Self {
        let seed = seed(label);
        let key = Es256Key::from_slice(&seed).expect("a valid scalar");
        let point = key.verifying_key().to_sec1_point(false);
        let point = point.as_bytes();
        let (x, y) = (b64(&point[1..33]), b64(&point[33..65]));
        let canonical = format!(r#"{{"crv":"P-256","kty":"EC","x":"{x}","y":"{y}"}}"#);
        Self {
            secret: Secret::Es256(Box::new(key)),
            alg: "ES256",
            kid: thumbprint(&canonical),
            jwk: json!({"kty": "EC", "alg": "ES256", "crv": "P-256", "x": x, "y": y}),
        }
        .record(label, seed)
    }

    pub(crate) fn es384(label: &str) -> Self {
        let seed = seed(label);
        let key = Es384Key::from_slice(&pad(&seed, 48)).expect("a valid scalar");
        let point = key.verifying_key().to_sec1_point(false);
        let point = point.as_bytes();
        let (x, y) = (b64(&point[1..49]), b64(&point[49..97]));
        let canonical = format!(r#"{{"crv":"P-384","kty":"EC","x":"{x}","y":"{y}"}}"#);
        Self {
            secret: Secret::Es384(Box::new(key)),
            alg: "ES384",
            kid: thumbprint(&canonical),
            jwk: json!({"kty": "EC", "alg": "ES384", "crv": "P-384", "x": x, "y": y}),
        }
        .record(label, seed)
    }

    pub(crate) fn ml_dsa(label: &str) -> Self {
        let seed = seed(label);
        let key = MlDsaSigningKey::<MlDsa65>::from_seed(&seed.into());
        let public = b64(key.verifying_key().encode().as_slice());
        let canonical = format!(r#"{{"alg":"ML-DSA-65","kty":"AKP","pub":"{public}"}}"#);
        Self {
            secret: Secret::MlDsa65(Box::new(key)),
            alg: "ML-DSA-65",
            kid: thumbprint(&canonical),
            jwk: json!({"kty": "AKP", "alg": "ML-DSA-65", "pub": public}),
        }
        .record(label, seed)
    }

    /// The signature over `input`: `r || s` with a low `s` for ES256, `r || s` for ES384, the pure ML-DSA-65 signature
    /// with the empty context otherwise.
    pub(crate) fn sign(&self, input: &[u8]) -> Vec<u8> {
        match &self.secret {
            Secret::Es256(key) => {
                let signature: p256::ecdsa::Signature = key.sign(input);
                signature.normalize_s().to_bytes().to_vec()
            }
            Secret::Es384(key) => {
                let signature: p384::ecdsa::Signature = key.sign(input);
                signature.to_bytes().to_vec()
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

const P256_ORDER: [u8; 32] = [
    0xff, 0xff, 0xff, 0xff, 0x00, 0x00, 0x00, 0x00, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
    0xbc, 0xe6, 0xfa, 0xad, 0xa7, 0x17, 0x9e, 0x84, 0xf3, 0xb9, 0xca, 0xc2, 0xfc, 0x63, 0x25, 0x51,
];

/// The signature `(r, n - s)`, which is as valid as `(r, s)` but has a high `s`.
pub(crate) fn with_high_s(signature: &[u8]) -> Vec<u8> {
    assert_eq!(signature.len(), 64, "an ES256 signature is r || s");
    let mut out = signature[..32].to_vec();
    let mut borrow = 0i16;
    let mut flipped = [0u8; 32];
    for i in (0..32).rev() {
        let mut digit = i16::from(P256_ORDER[i]) - i16::from(signature[32 + i]) - borrow;
        if digit < 0 {
            digit += 256;
            borrow = 1;
        } else {
            borrow = 0;
        }
        flipped[i] = u8::try_from(digit).expect("a digit");
    }
    assert_eq!(borrow, 0, "s is below the order");
    out.extend_from_slice(&flipped);
    out
}

const KEYS_README: &str = "# Test keys\n\nEvery signature in the vectors is made with a key from this list. The keys are public and are never used in production.\n\n`seeds.json` lists them by label. The `seed` of a key is the SHA-256 of `glemo-test-seed/` followed by its label, and from it everything else follows:\n\n- ES256 and ES384: the seed is the private scalar, big-endian and left-padded with zeros to 32 bytes for P-256 and to 48 bytes for P-384. Signatures follow RFC 6979, and ES256 signatures have a low `s`.\n- ML-DSA-65: the seed is the 32-byte seed `xi` of FIPS 204 key generation. Signatures are the deterministic variant with the empty context.\n\n`jwk` is the public key as the trust bundles carry it and `kid` is its RFC 7638 thumbprint with SHA-256. For an ML-DSA-65 key (`kty` `AKP`) the thumbprint covers `alg`, `kty` and `pub`, as RFC 9964 says.\n\n`cargo run -p glemo-vectors -- generate --out vectors` rewrites the directory.\n\nLicence: CC0-1.0.\n";

/// Adds `keys/README.md` and `keys/seeds.json`, which list the keys used while the corpus was built.
pub(crate) fn publish(corpus: &mut crate::corpus::Corpus) {
    corpus.insert("keys/README.md", KEYS_README);
    let keys: Vec<Value> = used()
        .into_iter()
        .map(|key| {
            json!({
                "label": key.label,
                "alg": key.alg,
                "seed": hex(&key.seed),
                "kid": key.kid,
                "jwk": key.jwk,
            })
        })
        .collect();
    let mut bytes = serde_json::to_vec_pretty(&json!({
        "derivation": "seed = SHA-256(\"glemo-test-seed/\" || label)",
        "keys": keys,
    }))
    .expect("serializable");
    bytes.push(b'\n');
    corpus.insert("keys/seeds.json", bytes);
}
