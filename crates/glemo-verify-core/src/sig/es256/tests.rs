//! The signatures of the Key Binding JWTs that RFC 9901 prints and the lenient `s` of the holder path, which only the
//! crate can reach.
//!
//! The tokens are the bytes of RFC 9901 sections 5.2, 8.2 and 8.3, the same as in `tests/rfc9901.rs`, which checks
//! that they have not drifted. Nothing here is derived from the verifier: a signature of the RFC that does not verify
//! is a defect of the verifier, never a reason to change a constant.

use super::*;
use alloc::format;
use alloc::vec::Vec;
use glemo_formats::base64url;
use glemo_formats::json;
use glemo_formats::kb_jwt::KbJwt;
use p256::ecdsa::SigningKey;
use p256::ecdsa::signature::Signer;

/// The Key Binding JWT of section 5.2, whose signature has a high `s`.
const S52_KB_JWT: &str = "eyJhbGciOiAiRVMyNTYiLCAidHlwIjogImtiK2p3dCJ9.eyJub25jZSI6ICIxMjM0NTY3ODkwIiwgImF1ZCI6ICJodHRwczovL3ZlcmlmaWVyLmV4YW1wbGUub3JnIiwgImlhdCI6IDE3NDg1MzcyNDQsICJzZF9oYXNoIjogIjBfQWYtMkItRWhMV1g1eWRoX3cyeHp3bU82aU02NkJfMlFDRWFuSTRmVVkifQ.T3SIus2OidNl41nmVkTZVCKKhOAX97aOldMyHFiYjHm261eLiJ1YiuONFiMN8QlCmYzDlBLAdPvrXh52KaLgUQ";
/// The Key Binding JWT of section 8.3, whose signature has a low `s`.
const S83_KB_JWT: &str = "eyJhbGciOiAiRVMyNTYiLCAidHlwIjogImtiK2p3dCJ9.eyJub25jZSI6ICIxMjM0NTY3ODkwIiwgImF1ZCI6ICJodHRwczovL3ZlcmlmaWVyLmV4YW1wbGUub3JnIiwgImlhdCI6IDE3NDg1MzcyNDQsICJzZF9oYXNoIjogInFieUlXUDNwaFZneEVzRFJpd2R3OVc2QkozZHhpUEx1bWNZcFBidTRFYjgifQ.VyZqxaVHh1XE6M-kuax_7Laq42uFDrx17lLG2jluyKgy_PqC85z4DVpISdMZDdSANGs-0zN2N7xnM-E1Pg0sOw";
/// The Key Binding JWT of section 8.2, whose signature has a high `s`.
const S82_KB_JWT: &str = "eyJhbGciOiAiRVMyNTYiLCAidHlwIjogImtiK2p3dCJ9.eyJub25jZSI6ICIxMjM0NTY3ODkwIiwgImF1ZCI6ICJodHRwczovL3ZlcmlmaWVyLmV4YW1wbGUub3JnIiwgImlhdCI6IDE3NDg1MzcyNDQsICJzZF9oYXNoIjogIlZqdFBzZ1pwUVRSeEtKdkRwU0otblhsWktFOVo5TGdENEZ5Q3d3b05NUncifQ.GrDvJ2jhYNmUvqdwVEIrxeTFEuI5qKSM7I6P95JmA6Wko-FBB5vPGQn0wvmdgjLCE2iDRh1r82zchjmABQ3V8w";

/// The `x` and `y` of the holder key that RFC 9901 prints in `cnf.jwk` of every example, which has no `alg`.
const HOLDER_X: &str = "TCAER19Zvu3OHF4j4W4vfSVoHIP1ILilDls7vCeGemc";
const HOLDER_Y: &str = "ZxjiWWbZMQGHVWKVQ4hbSIirsVfuecCE6t4jT9F2HZQ";

/// The order `n` of P-256.
const ORDER: [u8; 32] = [
    0xff, 0xff, 0xff, 0xff, 0x00, 0x00, 0x00, 0x00, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
    0xbc, 0xe6, 0xfa, 0xad, 0xa7, 0x17, 0x9e, 0x84, 0xf3, 0xb9, 0xca, 0xc2, 0xfc, 0x63, 0x25, 0x51,
];

fn jwk(x: &str, y: &str) -> json::Value {
    json::parse(format!(r#"{{"kty":"EC","crv":"P-256","x":"{x}","y":"{y}"}}"#).as_bytes())
        .expect("a JWK")
}

fn holder() -> PublicKey {
    PublicKey::from_holder_jwk(&jwk(HOLDER_X, HOLDER_Y)).expect("the holder key of the RFC")
}

/// `n - s` for big-endian 256-bit integers with `s <= n`.
fn order_minus(s: &[u8]) -> [u8; 32] {
    let mut out = [0u8; 32];
    let mut borrow = 0i16;
    for i in (0..32).rev() {
        let mut digit = i16::from(ORDER[i]) - i16::from(s[i]) - borrow;
        borrow = i16::from(digit < 0);
        if digit < 0 {
            digit += 256;
        }
        out[i] = u8::try_from(digit).expect("a digit");
    }
    assert_eq!(borrow, 0, "s must not exceed the order");
    out
}

fn high(signature: &[u8]) -> Vec<u8> {
    let mut out = signature[..32].to_vec();
    out.extend_from_slice(&order_minus(&signature[32..]));
    out
}

#[test]
fn verifies_the_signatures_of_the_key_binding_jwts_of_the_rfc_with_the_key_of_cnf() {
    let key = holder();
    for text in [S52_KB_JWT, S83_KB_JWT, S82_KB_JWT] {
        let token = KbJwt::parse(text).expect("a Key Binding JWT");
        assert_eq!(
            Es256.verify_allowing_high_s(&key, token.signing_input(), token.signature()),
            Ok(()),
            "{text}"
        );
    }
}

#[test]
fn the_signatures_of_sections_5_2_and_8_2_have_a_high_s_and_the_trait_method_rejects_them() {
    let key = holder();
    for text in [S52_KB_JWT, S82_KB_JWT] {
        let token = KbJwt::parse(text).expect("a Key Binding JWT");
        assert_eq!(
            Es256.verify(&key, token.signing_input(), token.signature()),
            Err(SigError::HighS),
            "{text}"
        );
        assert_eq!(
            Es256.verify_allowing_high_s(&key, token.signing_input(), token.signature()),
            Ok(()),
            "{text}"
        );
    }
}

#[test]
fn the_signature_of_section_8_3_has_a_low_s_and_both_paths_accept_it() {
    let token = KbJwt::parse(S83_KB_JWT).expect("a Key Binding JWT");
    for result in [
        Es256.verify(&holder(), token.signing_input(), token.signature()),
        Es256.verify_allowing_high_s(&holder(), token.signing_input(), token.signature()),
    ] {
        assert_eq!(result, Ok(()));
    }
}

#[test]
fn a_signature_of_the_rfc_does_not_verify_over_another_token() {
    let key = holder();
    let token = KbJwt::parse(S52_KB_JWT).expect("a Key Binding JWT");
    let other = KbJwt::parse(S83_KB_JWT).expect("a Key Binding JWT");
    assert_eq!(
        Es256.verify_allowing_high_s(&key, other.signing_input(), token.signature()),
        Err(SigError::Invalid)
    );
}

#[test]
fn the_issuer_path_still_rejects_the_high_s_that_the_holder_path_accepts() {
    let secret = SigningKey::from_slice(&[0x5a; 32]).expect("a valid scalar");
    let point = secret.verifying_key().to_sec1_point(false);
    let point = point.as_bytes();
    let key = PublicKey::from_holder_jwk(&jwk(
        &base64url::encode(&point[1..33]),
        &base64url::encode(&point[33..65]),
    ))
    .expect("a key");
    let message = b"the signing input";
    let signature: Signature = secret.sign(message);
    let signature = signature.normalize_s().to_bytes().to_vec();
    let high = high(&signature);
    assert_eq!(Es256.verify(&key, message, &signature), Ok(()));
    assert_eq!(Es256.verify(&key, message, &high), Err(SigError::HighS));
    assert_eq!(
        Es256.verify_allowing_high_s(&key, message, &signature),
        Ok(())
    );
    assert_eq!(Es256.verify_allowing_high_s(&key, message, &high), Ok(()));
    let mut flipped = high.clone();
    flipped[63] ^= 1;
    assert_eq!(
        Es256.verify_allowing_high_s(&key, message, &flipped),
        Err(SigError::Invalid)
    );
    assert_eq!(
        Es256.verify_allowing_high_s(&key, b"another input", &high),
        Err(SigError::Invalid)
    );
    assert_eq!(
        Es256.verify_allowing_high_s(&key, message, &high[..63]),
        Err(SigError::Invalid)
    );
    assert_eq!(
        Es256.verify_allowing_high_s(&key, message, &[0u8; 64]),
        Err(SigError::Invalid)
    );
}
