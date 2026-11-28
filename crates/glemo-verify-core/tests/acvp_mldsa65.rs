//! ML-DSA-65 verification against the NIST ACVP sigVer vectors (FIPS 204, external interface, pure) and the context rule
//! of RFC 9964.

mod common;

use common::{akp_jwk, data_json, fips204_verifies, hex, rustcrypto_verifies};
use glemo_verify_core::sig::{MlDsa65, PublicKey, SigError, SignatureBackend};
use ml_dsa::{KeyInit, Keypair, MlDsa65 as Params, SigningKey, VerifyingKey};

const ACVP: &str = "acvp/ML-DSA-sigVer-FIPS204-ML-DSA-65-external-pure.json";
const SIGNATURE_LEN: usize = 3309;
const PUBLIC_KEY_LEN: usize = 1952;

fn backend_verifies(public: &[u8], message: &[u8], signature: &[u8]) -> Result<(), SigError> {
    let key = PublicKey::from_jwk(&akp_jwk("ML-DSA-65", public)).expect("a 1952 byte key");
    MlDsa65.verify(&key, message, signature)
}

fn zero_seed_key() -> SigningKey<Params> {
    SigningKey::<Params>::from_seed(&[0u8; 32].into())
}

#[test]
fn mldsa65_acvp_sigver_all_cases() {
    let vectors = data_json(ACVP);
    let groups = vectors["testGroups"].as_array().expect("test groups");
    assert_eq!(groups.len(), 1);
    let group = &groups[0];
    assert_eq!(group["parameterSet"], "ML-DSA-65");
    assert_eq!(group["signatureInterface"], "external");
    assert_eq!(group["preHash"], "pure");

    let tests = group["tests"].as_array().expect("tests");
    assert_eq!(tests.len(), 15);
    let mut expected_pass = 0;
    let mut empty_context = 0;
    for test in tests {
        let id = test["tcId"].as_u64().expect("tcId");
        let public = hex(test["pk"].as_str().expect("pk"));
        let message = hex(test["message"].as_str().expect("message"));
        let context = hex(test["context"].as_str().expect("context"));
        let signature = hex(test["signature"].as_str().expect("signature"));
        let passed = test["testPassed"].as_bool().expect("testPassed");

        assert_eq!(public.len(), PUBLIC_KEY_LEN, "tcId {id}");
        assert_eq!(signature.len(), SIGNATURE_LEN, "tcId {id}");
        assert_eq!(
            rustcrypto_verifies(&public, &message, &context, &signature),
            passed,
            "ml-dsa on tcId {id}"
        );
        assert_eq!(
            fips204_verifies(&public, &message, &context, &signature),
            passed,
            "fips204 on tcId {id}"
        );

        let ours = backend_verifies(&public, &message, &signature);
        if passed && context.is_empty() {
            assert_eq!(ours, Ok(()), "tcId {id}");
        } else {
            assert_eq!(
                ours,
                Err(SigError::Invalid),
                "tcId {id} is rejected with the empty context"
            );
        }
        expected_pass += usize::from(passed);
        empty_context += usize::from(context.is_empty());
    }
    assert_eq!((expected_pass, empty_context), (3, 1));
}

#[test]
fn mldsa65_rejects_wrong_length() {
    let signing = zero_seed_key();
    let public = signing.verifying_key().encode();
    let message = b"glemo receipt signing input";
    let signature = signing
        .expanded_key()
        .sign_deterministic(message, &[])
        .expect("an empty context is valid")
        .encode();
    let signature = signature.as_slice();
    assert_eq!(signature.len(), SIGNATURE_LEN);
    assert_eq!(
        backend_verifies(public.as_slice(), message, signature),
        Ok(())
    );

    let mut longer = signature.to_vec();
    longer.push(0);
    let mut double = signature.to_vec();
    double.extend_from_slice(signature);
    for (name, bad) in [
        ("empty", Vec::new()),
        ("one byte short", signature[..SIGNATURE_LEN - 1].to_vec()),
        ("one byte long", longer),
        ("half", signature[..1654].to_vec()),
        ("twice", double),
        ("an ML-DSA-44 length", vec![0u8; 2420]),
        ("an ML-DSA-87 length", vec![0u8; 4627]),
    ] {
        assert_eq!(
            backend_verifies(public.as_slice(), message, &bad),
            Err(SigError::Invalid),
            "{name}"
        );
    }

    for length in [0, 1312, PUBLIC_KEY_LEN - 1, PUBLIC_KEY_LEN + 1, 2592] {
        assert_eq!(
            PublicKey::from_jwk(&akp_jwk("ML-DSA-65", &vec![7u8; length])).err(),
            Some(SigError::KeyMalformed),
            "a key of {length} bytes"
        );
    }
}

#[test]
fn mldsa65_context_is_always_empty() {
    let signing = zero_seed_key();
    let public = signing.verifying_key().encode();
    let public = public.as_slice();
    let message = b"glemo receipt signing input";

    let sign = |context: &[u8]| {
        signing
            .expanded_key()
            .sign_deterministic(message, context)
            .expect("a context of at most 255 bytes")
            .encode()
    };
    let empty = sign(&[]);
    assert_eq!(backend_verifies(public, message, empty.as_slice()), Ok(()));

    for context in [&b"x"[..], &[0u8], &[0u8; 255], b"glemo-receipt+jwt"] {
        let signature = sign(context);
        assert!(
            rustcrypto_verifies(public, message, context, signature.as_slice()),
            "the signature is valid for its own context"
        );
        assert!(fips204_verifies(
            public,
            message,
            context,
            signature.as_slice()
        ));
        assert_eq!(
            backend_verifies(public, message, signature.as_slice()),
            Err(SigError::Invalid),
            "context of {} bytes",
            context.len()
        );
    }

    assert!(!rustcrypto_verifies(
        public,
        message,
        b"x",
        empty.as_slice()
    ));
}

#[test]
fn mldsa65_verifier_key_is_the_one_the_signer_derives() {
    let signing = zero_seed_key();
    let derived = signing.verifying_key();
    let public =
        VerifyingKey::<Params>::new_from_slice(derived.encode().as_slice()).expect("1952 bytes");
    assert_eq!(public, derived);
}
