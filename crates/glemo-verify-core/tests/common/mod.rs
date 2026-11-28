//! Helpers shared by the signature tests: test data files, hexadecimal, base64url and JWK construction.

#![allow(dead_code)]

use base64ct::{Base64UrlUnpadded, Encoding};
use glemo_formats::json::{self, Value};
use std::fs;

pub(crate) mod bundle;
pub(crate) mod vectors_k;

pub(crate) const P256_ORDER: [u8; 32] = [
    0xff, 0xff, 0xff, 0xff, 0x00, 0x00, 0x00, 0x00, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
    0xbc, 0xe6, 0xfa, 0xad, 0xa7, 0x17, 0x9e, 0x84, 0xf3, 0xb9, 0xca, 0xc2, 0xfc, 0x63, 0x25, 0x51,
];

fn data(path: &str) -> Vec<u8> {
    fs::read(format!("{}/tests/data/{path}", env!("CARGO_MANIFEST_DIR")))
        .expect("the data file exists")
}

pub(crate) fn data_json(path: &str) -> serde_json::Value {
    serde_json::from_slice(&data(path)).expect("the data file is JSON")
}

pub(crate) fn hex(text: &str) -> Vec<u8> {
    assert!(text.len().is_multiple_of(2), "odd hexadecimal length");
    text.as_bytes()
        .chunks(2)
        .map(|pair| {
            let digits = core::str::from_utf8(pair).expect("ASCII hexadecimal");
            u8::from_str_radix(digits, 16).expect("hexadecimal digits")
        })
        .collect()
}

pub(crate) fn b64(bytes: &[u8]) -> String {
    Base64UrlUnpadded::encode_string(bytes)
}

pub(crate) fn b64_decode(text: &str) -> Vec<u8> {
    Base64UrlUnpadded::decode_vec(text).expect("canonical base64url")
}

pub(crate) fn jwk(text: &str) -> Value {
    json::parse(text.as_bytes()).expect("the JWK is valid receipt JSON")
}

pub(crate) fn ec_jwk(x: &[u8], y: &[u8]) -> Value {
    jwk(&format!(
        r#"{{"kty":"EC","alg":"ES256","crv":"P-256","x":"{}","y":"{}"}}"#,
        b64(x),
        b64(y)
    ))
}

pub(crate) fn akp_jwk(alg: &str, public: &[u8]) -> Value {
    jwk(&format!(
        r#"{{"kty":"AKP","alg":"{alg}","pub":"{}"}}"#,
        b64(public)
    ))
}

/// `n - s` for big-endian 256-bit integers with `s <= n`.
pub(crate) fn order_minus(s: &[u8; 32]) -> [u8; 32] {
    let mut out = [0u8; 32];
    let mut borrow = 0i16;
    for i in (0..32).rev() {
        let mut digit = i16::from(P256_ORDER[i]) - i16::from(s[i]) - borrow;
        if digit < 0 {
            digit += 256;
            borrow = 1;
        } else {
            borrow = 0;
        }
        out[i] = u8::try_from(digit).expect("a digit");
    }
    assert_eq!(borrow, 0, "s must not exceed the order");
    out
}

pub(crate) fn is_high(s: &[u8; 32]) -> bool {
    let low = order_minus(s);
    low.as_slice() < s.as_slice()
}

pub(crate) fn rs(signature: &[u8]) -> ([u8; 32], [u8; 32]) {
    assert_eq!(signature.len(), 64);
    let mut r = [0u8; 32];
    let mut s = [0u8; 32];
    r.copy_from_slice(&signature[..32]);
    s.copy_from_slice(&signature[32..]);
    (r, s)
}

pub(crate) fn join(r: &[u8; 32], s: &[u8; 32]) -> Vec<u8> {
    let mut out = r.to_vec();
    out.extend_from_slice(s);
    out
}

/// `ML-DSA.Verify` of FIPS 204 for ML-DSA-65 by the RustCrypto implementation, with an explicit context.
pub(crate) fn rustcrypto_verifies(
    public: &[u8],
    message: &[u8],
    context: &[u8],
    signature: &[u8],
) -> bool {
    use ml_dsa::{KeyInit, MlDsa65, Signature, VerifyingKey};
    let Ok(key) = VerifyingKey::<MlDsa65>::new_from_slice(public) else {
        return false;
    };
    let Ok(signature) = Signature::<MlDsa65>::try_from(signature) else {
        return false;
    };
    key.verify_with_context(message, context, &signature)
}

/// `ML-DSA.Verify` of FIPS 204 for ML-DSA-65 by the fips204 implementation, with an explicit context.
pub(crate) fn fips204_verifies(
    public: &[u8],
    message: &[u8],
    context: &[u8],
    signature: &[u8],
) -> bool {
    use fips204::ml_dsa_65::{PK_LEN, PublicKey, SIG_LEN};
    use fips204::traits::{SerDes, Verifier};
    let Ok(public) = <[u8; PK_LEN]>::try_from(public) else {
        return false;
    };
    let Ok(signature) = <[u8; SIG_LEN]>::try_from(signature) else {
        return false;
    };
    PublicKey::try_from_bytes(public).is_ok_and(|key| key.verify(message, &signature, context))
}

/// Converts a `serde_json` value to the strict value type of the verifier.
pub(crate) fn to_value(value: &serde_json::Value) -> Value {
    json::parse(&serde_json::to_vec(value).expect("serializable"))
        .expect("the value is valid receipt JSON")
}
