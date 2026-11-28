//! The ML-DSA-65 JOSE example of RFC 9964 Appendix A.1: key, thumbprint and signature.

mod common;

use common::{b64, b64_decode, data_json, hex, to_value};
use glemo_verify_core::sig::{MlDsa65, PublicKey, SigError, SignatureBackend, thumbprint};
use ml_dsa::{Keypair, MlDsa65 as Params, SigningKey};

fn example() -> serde_json::Value {
    data_json("rfc9964/ml_dsa_65_jose.json")
}

fn public_jwk(with_kid: bool) -> serde_json::Value {
    let mut jwk = example()["jwk"].clone();
    let members = jwk.as_object_mut().expect("the JWK is an object");
    members.remove("priv");
    if !with_kid {
        members.remove("kid");
    }
    jwk
}

#[test]
fn akp_thumbprint_matches_rfc9964_example() {
    let example = example();
    let kid = example["jwk"]["kid"].as_str().expect("kid");
    assert_eq!(kid, "Suiu29qbfuaBaR4Ats-c6XQBePB_OpAxAwcTR_0KXVM");

    let key = PublicKey::from_jwk(&to_value(&public_jwk(false))).expect("a valid AKP key");
    assert_eq!(b64(&thumbprint(&key)), kid);

    let with_kid =
        PublicKey::from_jwk(&to_value(&public_jwk(true))).expect("the kid is the thumbprint");
    assert_eq!(thumbprint(&with_kid), thumbprint(&key));
}

#[test]
fn akp_thumbprint_depends_on_alg_kty_and_pub_only() {
    let mut jwk = public_jwk(true);
    jwk["use"] = "sig".into();
    jwk["key_ops"] = serde_json::json!(["verify"]);
    jwk["nbf"] = 1_700_000_000.into();
    let key = PublicKey::from_jwk(&to_value(&jwk)).expect("extra members do not change the key");
    assert_eq!(
        b64(&thumbprint(&key)),
        "Suiu29qbfuaBaR4Ats-c6XQBePB_OpAxAwcTR_0KXVM"
    );
}

#[test]
fn mldsa65_rfc9964_example_verifies() {
    let example = example();
    let key = PublicKey::from_jwk(&to_value(&public_jwk(true))).expect("a valid AKP key");
    let input = hex(example["raw_to_be_signed"]
        .as_str()
        .expect("raw_to_be_signed"));
    let signature = hex(example["raw_signature"].as_str().expect("raw_signature"));
    assert_eq!(signature.len(), 3309);

    let jws = example["jws"].as_str().expect("the compact JWS");
    let parts: Vec<&str> = jws.split('.').collect();
    assert_eq!(parts.len(), 3);
    assert_eq!(input, format!("{}.{}", parts[0], parts[1]).into_bytes());
    assert_eq!(b64_decode(parts[2]), signature);

    assert_eq!(MlDsa65.verify(&key, &input, &signature), Ok(()));

    let mut modified = input.clone();
    modified[0] ^= 1;
    assert_eq!(
        MlDsa65.verify(&key, &modified, &signature),
        Err(SigError::Invalid)
    );
    let mut broken = signature.clone();
    broken[0] ^= 1;
    assert_eq!(
        MlDsa65.verify(&key, &input, &broken),
        Err(SigError::Invalid)
    );
}

#[test]
fn akp_example_public_key_is_derived_from_its_all_zero_seed() {
    let example = example();
    assert_eq!(example["priv"], "0".repeat(64));
    assert_eq!(example["jwk"]["priv"], "A".repeat(43));
    let derived = SigningKey::<Params>::from_seed(&[0u8; 32].into())
        .verifying_key()
        .encode();
    assert_eq!(
        derived.as_slice(),
        hex(example["raw_public_key"].as_str().expect("raw_public_key"))
    );
    assert_eq!(
        b64(derived.as_slice()),
        example["jwk"]["pub"].as_str().expect("pub")
    );
}

#[test]
fn akp_key_with_private_material_is_rejected() {
    let jwk = example()["jwk"].clone();
    assert!(jwk.get("priv").is_some());
    assert_eq!(
        PublicKey::from_jwk(&to_value(&jwk)).err(),
        Some(SigError::KeyPrivate)
    );
}
