//! ECDSA P-256 SHA-256 (IEEE P1363) and ML-DSA-65 verification against Project Wycheproof, under the stricter rules of the
//! receipt profile: low `s` for ES256 and the empty context for ML-DSA-65.

mod common;

use common::{
    data_json, ec_jwk, fips204_verifies, hex, is_high, rs, rustcrypto_verifies, to_value,
};
use glemo_verify_core::sig::{Es256, MlDsa65, PublicKey, SigError, SignatureBackend};
use serde_json::Value as Json;

fn text<'a>(value: &'a Json, name: &str) -> &'a str {
    value[name]
        .as_str()
        .unwrap_or_else(|| panic!("{name} is a string"))
}

fn groups(file: &Json) -> &Vec<Json> {
    file["testGroups"].as_array().expect("test groups")
}

fn tests(group: &Json) -> &Vec<Json> {
    group["tests"].as_array().expect("tests")
}

#[test]
fn wycheproof_ecdsa_p256_sha256_p1363() {
    let file = data_json("wycheproof/ecdsa_secp256r1_sha256_p1363_test.json");
    assert_eq!(file["numberOfTests"], 262);

    let (mut accepted, mut high, mut rejected, mut total) = (0, 0, 0, 0);
    for group in groups(&file) {
        let point = &group["publicKey"];
        assert_eq!(point["curve"], "secp256r1");
        let uncompressed = hex(text(point, "uncompressed"));
        assert_eq!(uncompressed.len(), 65);
        assert_eq!(uncompressed[0], 4);
        let (x, y) = (uncompressed[1..33].to_vec(), uncompressed[33..].to_vec());
        let key = PublicKey::from_jwk(&ec_jwk(&x, &y))
            .expect("every Wycheproof key is a valid P-256 key");

        if let Some(jwk) = group.get("publicKeyJwk") {
            assert_eq!(common::b64_decode(text(jwk, "x")), x);
            assert_eq!(common::b64_decode(text(jwk, "y")), y);
            assert_eq!(
                jwk["kid"], "none",
                "Wycheproof marks its keys with a placeholder kid, which is not a thumbprint"
            );
            assert_eq!(
                PublicKey::from_jwk(&to_value(jwk)).err(),
                Some(SigError::KeyMalformed),
                "Wycheproof keys carry no alg"
            );
            let mut with_alg = jwk.clone();
            with_alg["alg"] = "ES256".into();
            assert_eq!(
                PublicKey::from_jwk(&to_value(&with_alg)).err(),
                Some(SigError::KidMismatch)
            );
        }

        for test in tests(group) {
            let id = test["tcId"].as_u64().expect("tcId");
            let message = hex(text(test, "msg"));
            let signature = hex(text(test, "sig"));
            let outcome = Es256.verify(&key, &message, &signature);
            total += 1;
            match text(test, "result") {
                "valid" => {
                    assert_eq!(signature.len(), 64, "tcId {id}");
                    let (_, s) = rs(&signature);
                    if is_high(&s) {
                        assert_eq!(
                            outcome,
                            Err(SigError::HighS),
                            "tcId {id}: a valid signature with s above n / 2"
                        );
                        high += 1;
                    } else {
                        assert_eq!(outcome, Ok(()), "tcId {id}: {}", text(test, "comment"));
                        accepted += 1;
                    }
                }
                "invalid" => {
                    assert!(
                        outcome.is_err(),
                        "tcId {id} must be rejected: {}",
                        text(test, "comment")
                    );
                    rejected += 1;
                }
                other => panic!("tcId {id}: unexpected result {other}"),
            }
        }
    }
    assert_eq!(total, 262);
    assert_eq!(accepted + high, 173);
    assert_eq!(rejected, 89);
    assert!(
        high > 0,
        "the vectors contain valid signatures with s above n / 2"
    );
}

#[test]
fn wycheproof_mldsa65_verify() {
    let file = data_json("wycheproof/mldsa_65_verify_test.json");
    assert_eq!(file["algorithm"], "ML-DSA-65");
    assert_eq!(file["numberOfTests"], 210);

    let (mut accepted, mut other_context, mut rejected, mut total) = (0, 0, 0, 0);
    for group in groups(&file) {
        let public = hex(text(group, "publicKey"));
        let jwk = common::akp_jwk("ML-DSA-65", &public);
        let key = match PublicKey::from_jwk(&jwk) {
            Ok(key) => {
                assert_eq!(public.len(), 1952);
                key
            }
            Err(error) => {
                assert_ne!(public.len(), 1952);
                assert_eq!(error, SigError::KeyMalformed);
                for test in tests(group) {
                    assert_eq!(text(test, "result"), "invalid", "tcId {}", test["tcId"]);
                    rejected += 1;
                    total += 1;
                }
                continue;
            }
        };

        for test in tests(group) {
            let id = test["tcId"].as_u64().expect("tcId");
            let message = hex(text(test, "msg"));
            let signature = hex(text(test, "sig"));
            let context = test
                .get("ctx")
                .map_or_else(Vec::new, |ctx| hex(ctx.as_str().expect("ctx")));
            let valid = text(test, "result") == "valid";
            total += 1;

            if signature.len() == 3309 {
                assert_eq!(
                    rustcrypto_verifies(&public, &message, &context, &signature),
                    valid,
                    "ml-dsa on tcId {id}"
                );
                assert_eq!(
                    fips204_verifies(&public, &message, &context, &signature),
                    valid,
                    "fips204 on tcId {id}"
                );
            }

            let outcome = MlDsa65.verify(&key, &message, &signature);
            if valid && context.is_empty() {
                assert_eq!(outcome, Ok(()), "tcId {id}: {}", text(test, "comment"));
                accepted += 1;
            } else {
                assert_eq!(
                    outcome,
                    Err(SigError::Invalid),
                    "tcId {id}: {}",
                    text(test, "comment")
                );
                if valid {
                    other_context += 1;
                } else {
                    rejected += 1;
                }
            }
        }
    }
    assert_eq!(total, 210);
    assert_eq!(accepted + other_context, 79);
    assert_eq!(other_context, 2);
    assert_eq!(rejected, 131);
}
