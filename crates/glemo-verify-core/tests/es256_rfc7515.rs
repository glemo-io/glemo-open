//! ES256 verification: the RFC 7515 Appendix A.3 example and the signature rules of profile section 3.2 step 6.

mod common;

use common::{P256_ORDER, b64_decode, ec_jwk, is_high, join, order_minus, rs};
use glemo_verify_core::sig::{Es256, PublicKey, SigError, SignatureBackend};
use p256::ecdsa::signature::{Signer, Verifier};
use p256::ecdsa::{Signature, SigningKey, VerifyingKey};

const X: &str = "f83OJ3D2xF1Bg8vub9tLe1gHMzV76e8Tus9uPHvRVEU";
const Y: &str = "x_FEzRu9m36HLN_tue659LNpXW6pCyStikYjKIWI5a0";
const D: &str = "jpsQnnGQmL-YBIffH1136cspYG6-0iY7X1fCE9-E9LI";
const SIGNING_INPUT: &str = "eyJhbGciOiJFUzI1NiJ9.eyJpc3MiOiJqb2UiLA0KICJleHAiOjEzMDA4MTkzODAsDQogImh0dHA6Ly9leGFtcGxlLmNvbS9pc19yb290Ijp0cnVlfQ";
const SIGNATURE: &str =
    "DtEhU3ljbEg8L38VWAfUAqOyKAM6-Xx-F4GawxaepmXFCgfTjDxw5djxLa8ISlSApmWQxfKTUJqPP3-Kg6NU1Q";

const RFC_R: [u8; 32] = [
    14, 209, 33, 83, 121, 99, 108, 72, 60, 47, 127, 21, 88, 7, 212, 2, 163, 178, 40, 3, 58, 249,
    124, 126, 23, 129, 154, 195, 22, 158, 166, 101,
];
const RFC_S: [u8; 32] = [
    197, 10, 7, 211, 140, 60, 112, 229, 216, 241, 45, 175, 8, 74, 84, 128, 166, 101, 144, 197, 242,
    147, 80, 154, 143, 63, 127, 138, 131, 163, 84, 213,
];

fn rfc_key() -> PublicKey {
    PublicKey::from_jwk(&ec_jwk(&b64_decode(X), &b64_decode(Y)))
        .expect("the RFC key is a valid P-256 key")
}

fn signing_key() -> SigningKey {
    SigningKey::from_slice(&b64_decode(D)).expect("the RFC private scalar is valid")
}

fn library_verifies(key: &VerifyingKey, message: &[u8], signature: &[u8]) -> bool {
    Signature::from_slice(signature).is_ok_and(|signature| key.verify(message, &signature).is_ok())
}

/// A valid signature by the RFC key over `message`, with `s` in low form, and its `r` and `s`.
fn low_s_signature(message: &[u8]) -> ([u8; 32], [u8; 32]) {
    let signature: Signature = signing_key().sign(message);
    let (r, s) = rs(&signature.to_bytes());
    if is_high(&s) {
        (r, order_minus(&s))
    } else {
        (r, s)
    }
}

#[test]
fn es256_rfc7515_appendix_a3_verifies() {
    let signature = b64_decode(SIGNATURE);
    assert_eq!(
        signature,
        join(&RFC_R, &RFC_S),
        "the RFC prints R and S as byte tables"
    );

    let public = rfc_key();
    let input = SIGNING_INPUT.as_bytes();

    let underlying =
        VerifyingKey::from_sec1_bytes(&[&[4u8][..], &b64_decode(X), &b64_decode(Y)].concat())
            .expect("a point on the curve");
    assert!(
        library_verifies(&underlying, input, &signature),
        "the RFC example is a valid ECDSA signature"
    );

    assert!(is_high(&RFC_S), "the RFC example has s above n / 2");
    assert_eq!(
        Es256.verify(&public, input, &signature),
        Err(SigError::HighS)
    );

    let low = join(&RFC_R, &order_minus(&RFC_S));
    assert_eq!(Es256.verify(&public, input, &low), Ok(()));
    assert_eq!(
        Es256.verify(&public, b"another signing input", &low),
        Err(SigError::Invalid)
    );
}

/// R-025.
#[test]
fn es256_rejects_high_s() {
    let public = rfc_key();
    let message = b"glemo receipt signing input";
    let (r, s) = low_s_signature(message);
    assert!(!is_high(&s));

    assert_eq!(Es256.verify(&public, message, &join(&r, &s)), Ok(()));

    let high = join(&r, &order_minus(&s));
    let underlying = VerifyingKey::from(&signing_key());
    assert!(
        library_verifies(&underlying, message, &high),
        "the underlying library accepts the high form, which is why the check is ours"
    );
    assert_eq!(Es256.verify(&public, message, &high), Err(SigError::HighS));
}

#[test]
fn es256_rejects_r_or_s_out_of_range() {
    let public = rfc_key();
    let message = b"glemo receipt signing input";
    let (r, s) = low_s_signature(message);

    let zero = [0u8; 32];
    let one = {
        let mut one = [0u8; 32];
        one[31] = 1;
        one
    };
    let mut above = P256_ORDER;
    above[31] = 0x52;
    let all_ones = [0xffu8; 32];
    let order_minus_one = order_minus(&one);

    assert_eq!(Es256.verify(&public, message, &join(&r, &s)), Ok(()));
    for (name, bad) in [
        ("r = 0", join(&zero, &s)),
        ("s = 0", join(&r, &zero)),
        ("r = n", join(&P256_ORDER, &s)),
        ("s = n", join(&r, &P256_ORDER)),
        ("r = n + 1", join(&above, &s)),
        ("s = n + 1", join(&r, &above)),
        ("r = 2^256 - 1", join(&all_ones, &s)),
        ("s = 2^256 - 1", join(&r, &all_ones)),
        ("r = 0, s = 0", join(&zero, &zero)),
    ] {
        assert_eq!(
            Es256.verify(&public, message, &bad),
            Err(SigError::Invalid),
            "{name}"
        );
    }

    let boundary = join(&r, &order_minus_one);
    assert_eq!(
        Es256.verify(&public, message, &boundary),
        Err(SigError::HighS),
        "s = n - 1 is in range and high"
    );
    let one_s = join(&r, &one);
    assert_eq!(
        Es256.verify(&public, message, &one_s),
        Err(SigError::Invalid),
        "s = 1 is in range and low, and does not verify"
    );
}

#[test]
fn es256_rejects_der_encoding() {
    let public = rfc_key();
    let message = b"glemo receipt signing input";
    let (r, s) = low_s_signature(message);
    let raw = join(&r, &s);
    assert_eq!(Es256.verify(&public, message, &raw), Ok(()));

    let signature = Signature::from_slice(&raw).expect("a valid signature");
    let der = signature.to_der();
    assert!((68..=72).contains(&der.as_bytes().len()));
    assert_eq!(der.as_bytes()[0], 0x30);
    assert_eq!(
        Es256.verify(&public, message, der.as_bytes()),
        Err(SigError::Invalid)
    );

    let mut padded = der.as_bytes().to_vec();
    padded.resize(64, 0);
    assert_eq!(
        Es256.verify(&public, message, &padded),
        Err(SigError::Invalid)
    );
    padded.truncate(63);
    assert_eq!(
        Es256.verify(&public, message, &padded),
        Err(SigError::Invalid)
    );

    let mut longer = raw.clone();
    longer.push(0);
    for bad in [&raw[..63], &longer[..], &[][..]] {
        assert_eq!(
            Es256.verify(&public, message, bad),
            Err(SigError::Invalid),
            "length {}",
            bad.len()
        );
    }
}

#[test]
fn es256_rejects_a_key_of_another_algorithm() {
    let post_quantum = PublicKey::from_jwk(&common::akp_jwk("ML-DSA-65", &[0u8; 1952]))
        .expect("any 1952 bytes are an ML-DSA-65 public key");
    assert_eq!(
        Es256.verify(&post_quantum, b"message", &[0u8; 64]),
        Err(SigError::AlgMismatch)
    );
}
