//! Public keys from JWK (RFC 7517) and the bindings of profile section 3.2 step 5: `alg` and `kid`.

mod common;

use common::{akp_jwk, b64, b64_decode, ec_jwk, jwk};
use glemo_formats::Code;
use glemo_formats::header::ProtectedHeader;
use glemo_formats::json::Value;
use glemo_verify_core::sig::{PublicKey, SigError, thumbprint};

const X: &str = "f83OJ3D2xF1Bg8vub9tLe1gHMzV76e8Tus9uPHvRVEU";
const Y: &str = "x_FEzRu9m36HLN_tue659LNpXW6pCyStikYjKIWI5a0";
const D: &str = "jpsQnnGQmL-YBIffH1136cspYG6-0iY7X1fCE9-E9LI";
/// The RFC 7638 thumbprint of the RFC 7515 A.3 key, computed independently over the canonical form of RFC 7638 section 3.
const EC_KID: &str = "oKIywvGUpTVTyxMQ3bwIIeQUudfr_CkLMjCE19ECD-U";

fn ec(members: &str) -> Value {
    jwk(&format!(
        r#"{{"kty":"EC","alg":"ES256","crv":"P-256","x":"{X}","y":"{Y}"{members}}}"#
    ))
}

/// An EC key whose `alg` is up to `members`.
fn ec_bare(members: &str) -> Value {
    jwk(&format!(
        r#"{{"kty":"EC","crv":"P-256","x":"{X}","y":"{Y}"{members}}}"#
    ))
}

fn akp(members: &str) -> Value {
    jwk(&format!(
        r#"{{"kty":"AKP","alg":"ML-DSA-65","pub":"{}"{members}}}"#,
        b64(&[3u8; 1952])
    ))
}

fn header(alg: &str, kid: &str) -> ProtectedHeader {
    ProtectedHeader::parse(
        format!(
            r#"{{"alg":"{alg}","kid":"{kid}","typ":"glemo-receipt+jwt","cty":"glemo-receipt-claims+json"}}"#
        )
        .as_bytes(),
    )
    .expect("a valid protected header")
}

fn load(value: &Value) -> Result<PublicKey, SigError> {
    PublicKey::from_jwk(value)
}

#[test]
fn ec_thumbprint_is_the_rfc7638_canonical_form() {
    let key = load(&ec("")).expect("a valid key");
    assert_eq!(b64(&thumbprint(&key)), EC_KID);
    let with_members = load(&ec_bare(&format!(
        r#","kid":"{EC_KID}","alg":"ES256","use":"sig","key_ops":["verify"],"purpose":"RECEIPT""#
    )))
    .expect("the thumbprint ignores optional members");
    assert_eq!(thumbprint(&with_members), thumbprint(&key));
}

#[test]
fn akp_thumbprint_is_over_alg_kty_and_pub() {
    let key = load(&akp("")).expect("a valid key");
    let public = b64(&[3u8; 1952]);
    let canonical = format!(r#"{{"alg":"ML-DSA-65","kty":"AKP","pub":"{public}"}}"#);
    let digest = {
        use sha2::{Digest, Sha256};
        Sha256::digest(canonical.as_bytes())
    };
    assert_eq!(thumbprint(&key).as_slice(), digest.as_slice());
}

/// K-006.
#[test]
fn alg_in_jwk_must_match() {
    assert!(load(&ec_bare(r#","alg":"ES256""#)).is_ok());
    assert_eq!(
        load(&ec_bare("")).err(),
        Some(SigError::KeyMalformed),
        "an EC key must declare its alg; the verifier never derives it from the key"
    );
    for alg in [
        "ML-DSA-65",
        "ES384",
        "ES512",
        "EdDSA",
        "RS256",
        "none",
        "es256",
        "",
    ] {
        assert_eq!(
            load(&ec_bare(&format!(r#","alg":"{alg}""#))).err(),
            Some(SigError::AlgMismatch),
            "an EC key with alg {alg:?}"
        );
    }
    assert_eq!(
        load(&ec_bare(r#","alg":256"#)).err(),
        Some(SigError::KeyMalformed)
    );

    for alg in [
        "ML-DSA-44",
        "ML-DSA-87",
        "ES256",
        "EdDSA",
        "ML-DSA-65-ES256",
    ] {
        let key = jwk(&format!(
            r#"{{"kty":"AKP","alg":"{alg}","pub":"{}"}}"#,
            b64(&[3u8; 1952])
        ));
        assert_eq!(
            load(&key).err(),
            Some(SigError::AlgMismatch),
            "an AKP key with alg {alg:?}"
        );
    }
    let missing = jwk(&format!(r#"{{"kty":"AKP","pub":"{}"}}"#, b64(&[3u8; 1952])));
    assert_eq!(load(&missing).err(), Some(SigError::KeyMalformed));

    let es256 = load(&ec(&format!(r#","kid":"{EC_KID}""#))).expect("a valid key");
    let ml_dsa = load(&akp("")).expect("a valid key");
    let es256_kid = b64(&thumbprint(&es256));
    let ml_dsa_kid = b64(&thumbprint(&ml_dsa));

    assert_eq!(es256.check_header(&header("ES256", &es256_kid)), Ok(()));
    assert_eq!(
        ml_dsa.check_header(&header("ML-DSA-65", &ml_dsa_kid)),
        Ok(())
    );
    assert_eq!(
        es256.check_header(&header("ML-DSA-65", &es256_kid)),
        Err(SigError::AlgMismatch)
    );
    assert_eq!(
        ml_dsa.check_header(&header("ES256", &ml_dsa_kid)),
        Err(SigError::AlgMismatch)
    );
    assert_eq!(
        es256.check_header(&header("EdDSA", &es256_kid)),
        Err(SigError::AlgMismatch)
    );
    assert_eq!(SigError::AlgMismatch.code(), Code::AlgMismatch);
}

/// K-007.
#[test]
fn kid_must_equal_thumbprint() {
    let key = load(&ec("")).expect("a valid key");
    let kid = b64(&thumbprint(&key));
    assert_eq!(kid, EC_KID);

    assert!(load(&ec(&format!(r#","kid":"{kid}""#))).is_ok());
    let other = b64(&thumbprint(&load(&akp("")).expect("a valid key")));
    let mut flipped = kid.clone().into_bytes();
    flipped[0] = if flipped[0] == b'A' { b'B' } else { b'A' };
    let flipped = String::from_utf8(flipped).expect("ASCII");
    let padded = format!("{kid}=");
    let non_canonical = format!("{}V", &kid[..42]);
    for (name, wrong) in [
        ("another key's thumbprint", other.as_str()),
        ("one symbol changed", flipped.as_str()),
        ("empty", ""),
        ("a name", "receipts-2026"),
        ("padded", padded.as_str()),
        ("non-canonical last symbol", non_canonical.as_str()),
    ] {
        assert_eq!(
            load(&ec(&format!(r#","kid":"{wrong}""#))).err(),
            Some(SigError::KidMismatch),
            "a JWK with kid {name}"
        );
        assert_eq!(
            key.check_header(&header("ES256", wrong)),
            Err(SigError::KidMismatch),
            "a header with kid {name}"
        );
    }
    assert_eq!(load(&ec(r#","kid":7"#)).err(), Some(SigError::KeyMalformed));

    assert_eq!(key.check_header(&header("ES256", &kid)), Ok(()));
    assert_eq!(
        key.check_header(&header("ML-DSA-65", &flipped)),
        Err(SigError::KidMismatch),
        "the kid is checked before the alg"
    );
    assert_eq!(SigError::KidMismatch.code(), Code::KeyUnknown);
}

#[test]
fn from_jwk_accepts_the_rfc7515_key_and_keeps_its_coordinates() {
    let key = load(&ec("")).expect("a valid key");
    assert_eq!(key.alg(), glemo_formats::header::Alg::Es256);
    let ml_dsa = load(&akp("")).expect("a valid key");
    assert_eq!(ml_dsa.alg(), glemo_formats::header::Alg::MlDsa65);
}

#[test]
fn from_jwk_rejects_private_keys() {
    assert_eq!(
        load(&ec(&format!(r#","d":"{D}""#))).err(),
        Some(SigError::KeyPrivate)
    );
    assert_eq!(load(&ec(r#","d":null"#)).err(), Some(SigError::KeyPrivate));
    assert_eq!(
        load(&akp(r#","priv":"AAAA""#)).err(),
        Some(SigError::KeyPrivate)
    );
    assert_eq!(
        load(&akp(r#","priv":null"#)).err(),
        Some(SigError::KeyPrivate)
    );
}

#[test]
fn from_jwk_rejects_keys_not_for_verification() {
    assert!(load(&ec(r#","use":"sig""#)).is_ok());
    assert!(load(&ec(r#","key_ops":["verify"]"#)).is_ok());
    assert!(load(&ec(r#","key_ops":["sign","verify"]"#)).is_ok());
    assert!(load(&akp(r#","use":"sig","key_ops":["verify"]"#)).is_ok());
    for (members, expected) in [
        (r#","use":"enc""#, SigError::KeyUse),
        (r#","use":"""#, SigError::KeyUse),
        (r#","use":1"#, SigError::KeyMalformed),
        (r#","key_ops":["sign"]"#, SigError::KeyUse),
        (r#","key_ops":[]"#, SigError::KeyUse),
        (r#","key_ops":"verify""#, SigError::KeyMalformed),
        (r#","key_ops":[1]"#, SigError::KeyMalformed),
        (r#","key_ops":["verify","verify"]"#, SigError::KeyMalformed),
        (
            r#","key_ops":["sign","verify","sign"]"#,
            SigError::KeyMalformed,
        ),
    ] {
        assert_eq!(load(&ec(members)).err(), Some(expected), "{members}");
        assert_eq!(load(&akp(members)).err(), Some(expected), "{members}");
    }
}

#[test]
fn from_jwk_rejects_malformed_keys() {
    let one = [1u8; 32];
    let flip = |text: &str, index: usize, symbol: char| {
        let mut chars: Vec<char> = text.chars().collect();
        chars[index] = symbol;
        chars.into_iter().collect::<String>()
    };
    let on_curve_x = b64_decode(X);
    let on_curve_y = b64_decode(Y);

    for (name, value) in [
        ("not an object", jwk("[]")),
        ("a string", jwk(r#""EC""#)),
        ("no kty", jwk(r#"{"crv":"P-256"}"#)),
        ("kty not a string", jwk(r#"{"kty":1}"#)),
        (
            "no crv",
            jwk(&format!(
                r#"{{"kty":"EC","alg":"ES256","x":"{X}","y":"{Y}"}}"#
            )),
        ),
        (
            "crv not a string",
            jwk(&format!(
                r#"{{"kty":"EC","alg":"ES256","crv":256,"x":"{X}","y":"{Y}"}}"#
            )),
        ),
        (
            "no x",
            jwk(&format!(
                r#"{{"kty":"EC","alg":"ES256","crv":"P-256","y":"{Y}"}}"#
            )),
        ),
        (
            "no y",
            jwk(&format!(
                r#"{{"kty":"EC","alg":"ES256","crv":"P-256","x":"{X}"}}"#
            )),
        ),
        (
            "x not a string",
            jwk(&format!(
                r#"{{"kty":"EC","alg":"ES256","crv":"P-256","x":1,"y":"{Y}"}}"#
            )),
        ),
        (
            "x with padding",
            jwk(&format!(
                r#"{{"kty":"EC","alg":"ES256","crv":"P-256","x":"{X}=","y":"{Y}"}}"#
            )),
        ),
        (
            "x with the standard alphabet",
            jwk(&format!(
                r#"{{"kty":"EC","alg":"ES256","crv":"P-256","x":"{}","y":"{Y}"}}"#,
                flip(X, 5, '+')
            )),
        ),
        (
            "x with a non-canonical last symbol",
            jwk(&format!(
                r#"{{"kty":"EC","alg":"ES256","crv":"P-256","x":"{}","y":"{Y}"}}"#,
                flip(X, 42, 'V')
            )),
        ),
        ("x of 31 bytes", ec_jwk(&on_curve_x[..31], &on_curve_y)),
        ("y of 31 bytes", ec_jwk(&on_curve_x, &on_curve_y[..31])),
        (
            "x of 33 bytes",
            ec_jwk(&[&[0u8][..], &on_curve_x].concat(), &on_curve_y),
        ),
        (
            "y of 33 bytes",
            ec_jwk(&on_curve_x, &[&[0u8][..], &on_curve_y].concat()),
        ),
        ("x empty", ec_jwk(&[], &on_curve_y)),
        (
            "the point at infinity as zeros",
            ec_jwk(&[0u8; 32], &[0u8; 32]),
        ),
        ("a point off the curve", ec_jwk(&on_curve_x, &one)),
        (
            "y of another point",
            ec_jwk(
                &on_curve_x,
                &b64_decode("y_FEzRu9m36HLN_tue659LNpXW6pCyStikYjKIWI5a0"),
            ),
        ),
        (
            "x not below the field prime",
            ec_jwk(&[0xff; 32], &on_curve_y),
        ),
        ("AKP without pub", jwk(r#"{"kty":"AKP","alg":"ML-DSA-65"}"#)),
        (
            "AKP pub not a string",
            jwk(r#"{"kty":"AKP","alg":"ML-DSA-65","pub":[1]}"#),
        ),
        (
            "AKP alg not a string",
            jwk(&format!(
                r#"{{"kty":"AKP","alg":65,"pub":"{}"}}"#,
                b64(&[3u8; 1952])
            )),
        ),
        (
            "AKP pub padded",
            jwk(&format!(
                r#"{{"kty":"AKP","alg":"ML-DSA-65","pub":"{}="}}"#,
                b64(&[3u8; 1952])
            )),
        ),
        ("AKP pub of 1951 bytes", akp_jwk("ML-DSA-65", &[3u8; 1951])),
        ("AKP pub of 1953 bytes", akp_jwk("ML-DSA-65", &[3u8; 1953])),
        ("AKP pub empty", akp_jwk("ML-DSA-65", &[])),
    ] {
        assert_eq!(load(&value).err(), Some(SigError::KeyMalformed), "{name}");
    }
}

#[test]
fn from_jwk_rejects_unsupported_key_types_and_curves() {
    for (name, value) in [
        ("kty RSA", jwk(r#"{"kty":"RSA","n":"AQAB","e":"AQAB"}"#)),
        (
            "kty OKP",
            jwk(
                r#"{"kty":"OKP","crv":"Ed25519","x":"11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo"}"#,
            ),
        ),
        ("kty oct", jwk(r#"{"kty":"oct","k":"AAAA"}"#)),
        (
            "kty lower case",
            jwk(&format!(
                r#"{{"kty":"ec","crv":"P-256","x":"{X}","y":"{Y}"}}"#
            )),
        ),
        (
            "crv P-384",
            jwk(&format!(
                r#"{{"kty":"EC","alg":"ES256","crv":"P-384","x":"{X}","y":"{Y}"}}"#
            )),
        ),
        (
            "crv P-521",
            jwk(&format!(
                r#"{{"kty":"EC","alg":"ES256","crv":"P-521","x":"{X}","y":"{Y}"}}"#
            )),
        ),
        (
            "crv secp256k1",
            jwk(&format!(
                r#"{{"kty":"EC","alg":"ES256","crv":"secp256k1","x":"{X}","y":"{Y}"}}"#
            )),
        ),
        (
            "crv p-256",
            jwk(&format!(
                r#"{{"kty":"EC","alg":"ES256","crv":"p-256","x":"{X}","y":"{Y}"}}"#
            )),
        ),
    ] {
        assert_eq!(load(&value).err(), Some(SigError::KeyUnsupported), "{name}");
    }
}

#[test]
fn sig_errors_map_to_registry_codes() {
    assert_eq!(SigError::Invalid.code(), Code::SigInvalid);
    assert_eq!(SigError::HighS.code(), Code::SigHighS);
    assert_eq!(SigError::AlgMismatch.code(), Code::AlgMismatch);
    for error in [
        SigError::KeyMalformed,
        SigError::KeyUnsupported,
        SigError::KeyPrivate,
        SigError::KeyUse,
        SigError::KidMismatch,
    ] {
        assert_eq!(error.code(), Code::KeyUnknown, "{error}");
    }
}
