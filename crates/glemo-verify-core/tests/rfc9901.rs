//! The Key Binding JWT of RFC 9901 as an independent check of step 9: the `sd_hash` and the signatures of the examples
//! the RFC prints, which come from another implementation than this one.
//!
//! The constants are the bytes of RFC 9901 sections 5.2, 8.2 and 8.3, unwrapped from the lines of the text. Nothing in
//! the tests is derived from the verifier: a value that does not reproduce is a defect of the verifier, never a reason
//! to change a constant.

mod common;

use common::{b64_decode, to_value};
use glemo_formats::json::{self, Value};
use glemo_formats::kb_jwt::KbJwt;
use glemo_verify_core::key_binding::sd_hash;
use glemo_verify_core::sig::{Es256, PublicKey, SigError, SignatureBackend, thumbprint};

/// The issuer-signed JWT of the presentation of section 5.2, in its three parts.
const S52_PROTECTED: &str = "eyJhbGciOiAiRVMyNTYiLCAidHlwIjogImV4YW1wbGUrc2Qtand0In0";
const S52_PAYLOAD: &str = "eyJfc2QiOiBbIkNyUWU3UzVrcUJBSHQtbk1ZWGdjNmJkdDJTSDVhVFkxc1VfTS1QZ2tqUEkiLCAiSnpZakg0c3ZsaUgwUjNQeUVNZmVadTZKdDY5dTVxZWhabzdGN0VQWWxTRSIsICJQb3JGYnBLdVZ1Nnh5bUphZ3ZrRnNGWEFiUm9jMkpHbEFVQTJCQTRvN2NJIiwgIlRHZjRvTGJnd2Q1SlFhSHlLVlFaVTlVZEdFMHc1cnREc3JaemZVYW9tTG8iLCAiWFFfM2tQS3QxWHlYN0tBTmtxVlI2eVoyVmE1TnJQSXZQWWJ5TXZSS0JNTSIsICJYekZyendzY002R242Q0pEYzZ2Vks4QmtNbmZHOHZPU0tmcFBJWmRBZmRFIiwgImdiT3NJNEVkcTJ4Mkt3LXc1d1BFemFrb2I5aFYxY1JEMEFUTjNvUUw5Sk0iLCAianN1OXlWdWx3UVFsaEZsTV8zSmx6TWFTRnpnbGhRRzBEcGZheVF3TFVLNCJdLCAiaXNzIjogImh0dHBzOi8vaXNzdWVyLmV4YW1wbGUuY29tIiwgImlhdCI6IDE2ODMwMDAwMDAsICJleHAiOiAxODgzMDAwMDAwLCAic3ViIjogInVzZXJfNDIiLCAibmF0aW9uYWxpdGllcyI6IFt7Ii4uLiI6ICJwRm5kamtaX1ZDem15VGE2VWpsWm8zZGgta284YUlLUWM5RGxHemhhVllvIn0sIHsiLi4uIjogIjdDZjZKa1B1ZHJ5M2xjYndIZ2VaOGtoQXYxVTFPU2xlclAwVmtCSnJXWjAifV0sICJfc2RfYWxnIjogInNoYS0yNTYiLCAiY25mIjogeyJqd2siOiB7Imt0eSI6ICJFQyIsICJjcnYiOiAiUC0yNTYiLCAieCI6ICJUQ0FFUjE5WnZ1M09IRjRqNFc0dmZTVm9ISVAxSUxpbERsczd2Q2VHZW1jIiwgInkiOiAiWnhqaVdXYlpNUUdIVldLVlE0aGJTSWlyc1ZmdWVjQ0U2dDRqVDlGMkhaUSJ9fX0";
const S52_SIGNATURE: &str =
    "MczwjBFGtzf-6WMT-hIvYbkb11NrV1WMO-jTijpMPNbswNzZ87wY2uHz-CXo6R04b7jYrpj9mNRAvVssXou1iw";
const S52_DISCLOSURES: [&str; 4] = [
    "WyJlbHVWNU9nM2dTTklJOEVZbnN4QV9BIiwgImZhbWlseV9uYW1lIiwgIkRvZSJd",
    "WyJBSngtMDk1VlBycFR0TjRRTU9xUk9BIiwgImFkZHJlc3MiLCB7InN0cmVldF9hZGRyZXNzIjogIjEyMyBNYWluIFN0IiwgImxvY2FsaXR5IjogIkFueXRvd24iLCAicmVnaW9uIjogIkFueXN0YXRlIiwgImNvdW50cnkiOiAiVVMifV0",
    "WyIyR0xDNDJzS1F2ZUNmR2ZyeU5STjl3IiwgImdpdmVuX25hbWUiLCAiSm9obiJd",
    "WyJsa2x4RjVqTVlsR1RQVW92TU5JdkNBIiwgIlVTIl0",
];
/// The Key Binding JWT of section 5.2.
const S52_KB_JWT: &str = "eyJhbGciOiAiRVMyNTYiLCAidHlwIjogImtiK2p3dCJ9.eyJub25jZSI6ICIxMjM0NTY3ODkwIiwgImF1ZCI6ICJodHRwczovL3ZlcmlmaWVyLmV4YW1wbGUub3JnIiwgImlhdCI6IDE3NDg1MzcyNDQsICJzZF9oYXNoIjogIjBfQWYtMkItRWhMV1g1eWRoX3cyeHp3bU82aU02NkJfMlFDRWFuSTRmVVkifQ.T3SIus2OidNl41nmVkTZVCKKhOAX97aOldMyHFiYjHm261eLiJ1YiuONFiMN8QlCmYzDlBLAdPvrXh52KaLgUQ";
/// The `sd_hash` printed in the payload of the Key Binding JWT of section 5.2.
const S52_SD_HASH: &str = "0_Af-2B-EhLWX5ydh_w2xzwmO6iM66B_2QCEanI4fUY";
/// The General JSON Serialization of section 8.3, in the members that the digest and the signatures use.
const S83_PAYLOAD: &str = "eyJfc2QiOiBbIjRIQm42YUlZM1d0dUdHV1R4LXFVajZjZGs2V0JwWnlnbHRkRmF2UGE3TFkiLCAiOHNtMVFDZjAyMXBObkhBQ0k1c1A0bTRLWmd5Tk9PQVljVGo5SE5hQzF3WSIsICJjZ0ZkaHFQbzgzeFlObEpmYWNhQ2FhN3VQOVJDUjUwVkU1UjRMQVE5aXFVIiwgImpNQ1hWei0tOWI4eDM3WWNvRGZYUWluencxd1pjY2NmRlJCQ0ZHcWRHMm8iXSwgImlzcyI6ICJodHRwczovL2lzc3Vlci5leGFtcGxlLmNvbSIsICJpYXQiOiAxNjgzMDAwMDAwLCAiZXhwIjogMTg4MzAwMDAwMCwgIl9zZF9hbGciOiAic2hhLTI1NiIsICJjbmYiOiB7Imp3ayI6IHsia3R5IjogIkVDIiwgImNydiI6ICJQLTI1NiIsICJ4IjogIlRDQUVSMTladnUzT0hGNGo0VzR2ZlNWb0hJUDFJTGlsRGxzN3ZDZUdlbWMiLCAieSI6ICJaeGppV1diWk1RR0hWV0tWUTRoYlNJaXJzVmZ1ZWNDRTZ0NGpUOUYySFpRIn19fQ";
const S83_PROTECTED_0: &str = "eyJhbGciOiAiRVMyNTYiLCAidHlwIjogImV4YW1wbGUrc2Qtand0In0";
const S83_SIGNATURE_0: &str =
    "dz1N3uvhVHJjldyXwppmBLieTj0vuBMbzL06rnrLIuxEQb9BHoIOwGrWh-UadW4orRpEiEtjf7xyHDONMJ6tBw";
const S83_SIGNATURE_1: &str =
    "kuXio_U88RH_-fihAPET4AFUjj0BpxsT6yddMFIr6pfHKtAe0FOJNWQxU42rfnORuNQNTgGsf2A8LjEba5inNg";
const S83_PROTECTED_1: &str = "eyJhbGciOiAiRVMyNTYiLCAidHlwIjogImV4YW1wbGUrc2Qtand0In0";
const S83_DISCLOSURES: [&str; 2] = [
    "WyI2SWo3dE0tYTVpVlBHYm9TNXRtdlZBIiwgImZhbWlseV9uYW1lIiwgIkRvZSJd",
    "WyJlbHVWNU9nM2dTTklJOEVZbnN4QV9BIiwgImdpdmVuX25hbWUiLCAiSm9obiJd",
];
const S83_KB_JWT: &str = "eyJhbGciOiAiRVMyNTYiLCAidHlwIjogImtiK2p3dCJ9.eyJub25jZSI6ICIxMjM0NTY3ODkwIiwgImF1ZCI6ICJodHRwczovL3ZlcmlmaWVyLmV4YW1wbGUub3JnIiwgImlhdCI6IDE3NDg1MzcyNDQsICJzZF9oYXNoIjogInFieUlXUDNwaFZneEVzRFJpd2R3OVc2QkozZHhpUEx1bWNZcFBidTRFYjgifQ.VyZqxaVHh1XE6M-kuax_7Laq42uFDrx17lLG2jluyKgy_PqC85z4DVpISdMZDdSANGs-0zN2N7xnM-E1Pg0sOw";
/// The `sd_hash` printed in the payload of the Key Binding JWT of section 8.3.
const S83_SD_HASH: &str = "qbyIWP3phVgxEsDRiwdw9W6BJ3dxiPLumcYpPbu4Eb8";
/// The Flattened JSON Serialization with a Key Binding JWT of section 8.2.
const S82_PAYLOAD: &str = "eyJfc2QiOiBbIjRIQm42YUlZM1d0dUdHV1R4LXFVajZjZGs2V0JwWnlnbHRkRmF2UGE3TFkiLCAiOHNtMVFDZjAyMXBObkhBQ0k1c1A0bTRLWmd5Tk9PQVljVGo5SE5hQzF3WSIsICJjZ0ZkaHFQbzgzeFlObEpmYWNhQ2FhN3VQOVJDUjUwVkU1UjRMQVE5aXFVIiwgImpNQ1hWei0tOWI4eDM3WWNvRGZYUWluencxd1pjY2NmRlJCQ0ZHcWRHMm8iXSwgImlzcyI6ICJodHRwczovL2lzc3Vlci5leGFtcGxlLmNvbSIsICJpYXQiOiAxNjgzMDAwMDAwLCAiZXhwIjogMTg4MzAwMDAwMCwgIl9zZF9hbGciOiAic2hhLTI1NiIsICJjbmYiOiB7Imp3ayI6IHsia3R5IjogIkVDIiwgImNydiI6ICJQLTI1NiIsICJ4IjogIlRDQUVSMTladnUzT0hGNGo0VzR2ZlNWb0hJUDFJTGlsRGxzN3ZDZUdlbWMiLCAieSI6ICJaeGppV1diWk1RR0hWV0tWUTRoYlNJaXJzVmZ1ZWNDRTZ0NGpUOUYySFpRIn19fQ";
const S82_PROTECTED: &str = "eyJhbGciOiAiRVMyNTYiLCAidHlwIjogImV4YW1wbGUrc2Qtand0In0";
const S82_SIGNATURE: &str =
    "3oOtvPxU3QdDWUmfGexVB5rWyON2f1atg5rL825bvvD1g7ywjKDKy2UHqHoH2QS4FA99JbG5qnlqFaGXFChfjQ";
const S82_DISCLOSURES: [&str; 2] = [
    "WyI2SWo3dE0tYTVpVlBHYm9TNXRtdlZBIiwgImZhbWlseV9uYW1lIiwgIkRvZSJd",
    "WyJlbHVWNU9nM2dTTklJOEVZbnN4QV9BIiwgImdpdmVuX25hbWUiLCAiSm9obiJd",
];
const S82_KB_JWT: &str = "eyJhbGciOiAiRVMyNTYiLCAidHlwIjogImtiK2p3dCJ9.eyJub25jZSI6ICIxMjM0NTY3ODkwIiwgImF1ZCI6ICJodHRwczovL3ZlcmlmaWVyLmV4YW1wbGUub3JnIiwgImlhdCI6IDE3NDg1MzcyNDQsICJzZF9oYXNoIjogIlZqdFBzZ1pwUVRSeEtKdkRwU0otblhsWktFOVo5TGdENEZ5Q3d3b05NUncifQ.GrDvJ2jhYNmUvqdwVEIrxeTFEuI5qKSM7I6P95JmA6Wko-FBB5vPGQn0wvmdgjLCE2iDRh1r82zchjmABQ3V8w";
const S82_SD_HASH: &str = "VjtPsgZpQTRxKJvDpSJ-nXlZKE9Z9LgD4FyCwwoNMRw";

/// The `x` and `y` of the holder key that RFC 9901 prints in `cnf.jwk` of every example, which has no `alg`.
const HOLDER_X: &str = "TCAER19Zvu3OHF4j4W4vfSVoHIP1ILilDls7vCeGemc";
const HOLDER_Y: &str = "ZxjiWWbZMQGHVWKVQ4hbSIirsVfuecCE6t4jT9F2HZQ";

fn digest(text: &str) -> [u8; 32] {
    b64_decode(text).try_into().expect("a 32-byte digest")
}

fn holder_jwk_of(payload: &str) -> Value {
    let Value::Object(mut claims) = json::parse(&b64_decode(payload)).expect("the payload is JSON")
    else {
        panic!("the payload is an object");
    };
    let Some(Value::Object(mut cnf)) = claims.remove("cnf") else {
        panic!("the payload has cnf");
    };
    cnf.remove("jwk").expect("cnf.jwk")
}

fn holder_key(payload: &str) -> PublicKey {
    PublicKey::from_holder_jwk(&holder_jwk_of(payload)).expect("the holder key of the RFC")
}

#[test]
fn the_holder_key_of_the_examples_has_no_alg_and_is_the_one_in_cnf() {
    for payload in [S52_PAYLOAD, S83_PAYLOAD, S82_PAYLOAD] {
        let jwk = holder_jwk_of(payload);
        let expected = to_value(&serde_json::json!({
            "kty": "EC", "crv": "P-256", "x": HOLDER_X, "y": HOLDER_Y
        }));
        assert_eq!(jwk, expected);
    }
}

#[test]
fn reproduces_the_sd_hash_of_the_presentation_of_section_5_2() {
    let computed = sd_hash(S52_PROTECTED, S52_PAYLOAD, S52_SIGNATURE, &S52_DISCLOSURES);
    assert_eq!(computed, digest(S52_SD_HASH));
    let token = KbJwt::parse(S52_KB_JWT).expect("the Key Binding JWT of section 5.2");
    assert_eq!(token.sd_hash, computed, "the token says the same");
}

#[test]
fn reproduces_the_sd_hash_of_the_general_json_example_of_section_8_3() {
    let computed = sd_hash(
        S83_PROTECTED_0,
        S83_PAYLOAD,
        S83_SIGNATURE_0,
        &S83_DISCLOSURES,
    );
    assert_eq!(computed, digest(S83_SD_HASH));
    let token = KbJwt::parse(S83_KB_JWT).expect("the Key Binding JWT of section 8.3");
    assert_eq!(token.sd_hash, computed);
}

#[test]
fn reproduces_the_sd_hash_of_the_flattened_json_example_of_section_8_2() {
    let computed = sd_hash(S82_PROTECTED, S82_PAYLOAD, S82_SIGNATURE, &S82_DISCLOSURES);
    assert_eq!(computed, digest(S82_SD_HASH));
    let token = KbJwt::parse(S82_KB_JWT).expect("the Key Binding JWT of section 8.2");
    assert_eq!(token.sd_hash, computed);
}

#[test]
fn the_second_signature_of_section_8_3_gives_another_digest() {
    let second = sd_hash(
        S83_PROTECTED_1,
        S83_PAYLOAD,
        S83_SIGNATURE_1,
        &S83_DISCLOSURES,
    );
    assert_ne!(second, digest(S83_SD_HASH));
    assert_eq!(
        second,
        digest("yYwEsH-jXw5JSuHPxixNFkYEaRy3nllnHw_W5qfgaXU"),
        "SHA-256 of the compact form rebuilt with the second signature, computed apart from this crate"
    );
}

#[test]
fn the_digest_covers_every_part_and_their_order() {
    let [first, second, third, fourth] = S52_DISCLOSURES;
    let base = sd_hash(S52_PROTECTED, S52_PAYLOAD, S52_SIGNATURE, &S52_DISCLOSURES);
    let altered = [
        sd_hash(
            S52_PROTECTED,
            S52_PAYLOAD,
            S52_SIGNATURE,
            &[first, second, third],
        ),
        sd_hash(
            S52_PROTECTED,
            S52_PAYLOAD,
            S52_SIGNATURE,
            &[second, first, third, fourth],
        ),
        sd_hash(
            S52_PROTECTED,
            S52_PAYLOAD,
            S52_SIGNATURE,
            &[first, second, third, fourth, first],
        ),
        sd_hash(S52_PROTECTED, S52_PAYLOAD, S52_SIGNATURE, &[]),
        sd_hash(S52_PROTECTED, S52_PAYLOAD, "AAAA", &S52_DISCLOSURES),
        sd_hash(S52_PROTECTED, "AAAA", S52_SIGNATURE, &S52_DISCLOSURES),
        sd_hash("AAAA", S52_PAYLOAD, S52_SIGNATURE, &S52_DISCLOSURES),
    ];
    for (index, other) in altered.iter().enumerate() {
        assert_ne!(*other, base, "variant {index}");
    }
    assert_eq!(
        sd_hash(S52_PROTECTED, S52_PAYLOAD, S52_SIGNATURE, &[]),
        digest("fnaGcDGwVMVENneLgdG7dCSUC3glIiR7TsOK3C6BE_0"),
        "the digest of the issuer-signed JWT and one tilde, with no disclosure"
    );
}

#[track_caller]
fn verifies(payload: &str, kb_jwt: &str) {
    let key = holder_key(payload);
    let token = KbJwt::parse(kb_jwt).expect("a Key Binding JWT");
    assert_eq!(
        Es256.verify_allowing_high_s(&key, token.signing_input(), token.signature()),
        Ok(())
    );
}

#[test]
fn verifies_the_signatures_of_the_key_binding_jwts_of_the_rfc_with_the_key_of_cnf() {
    verifies(S52_PAYLOAD, S52_KB_JWT);
    verifies(S83_PAYLOAD, S83_KB_JWT);
    verifies(S82_PAYLOAD, S82_KB_JWT);
}

#[test]
fn the_signatures_of_sections_5_2_and_8_2_have_a_high_s_and_the_issuer_path_still_rejects_them() {
    for (payload, kb_jwt) in [(S52_PAYLOAD, S52_KB_JWT), (S82_PAYLOAD, S82_KB_JWT)] {
        let key = holder_key(payload);
        let token = KbJwt::parse(kb_jwt).expect("a Key Binding JWT");
        assert_eq!(
            Es256.verify(&key, token.signing_input(), token.signature()),
            Err(SigError::HighS)
        );
    }
}

#[test]
fn the_signature_of_section_8_3_has_a_low_s_and_both_paths_accept_it() {
    let key = holder_key(S83_PAYLOAD);
    let token = KbJwt::parse(S83_KB_JWT).expect("a Key Binding JWT");
    assert_eq!(
        Es256.verify(&key, token.signing_input(), token.signature()),
        Ok(())
    );
}

#[test]
fn a_signature_of_the_rfc_does_not_verify_over_another_token() {
    let key = holder_key(S52_PAYLOAD);
    let token = KbJwt::parse(S52_KB_JWT).expect("a Key Binding JWT");
    let other = KbJwt::parse(S83_KB_JWT).expect("a Key Binding JWT");
    assert_eq!(
        Es256.verify_allowing_high_s(&key, other.signing_input(), token.signature()),
        Err(SigError::Invalid)
    );
}

#[test]
fn the_strict_key_reader_still_requires_alg_and_the_holder_reader_does_not() {
    let jwk = holder_jwk_of(S52_PAYLOAD);
    assert_eq!(
        PublicKey::from_jwk(&jwk).map(|_| ()),
        Err(SigError::KeyMalformed),
        "an EC key without alg is not a key of a trust bundle or of an issuer"
    );
    let key = PublicKey::from_holder_jwk(&jwk).expect("a holder key");
    let with_alg = to_value(&serde_json::json!({
        "kty": "EC", "alg": "ES256", "crv": "P-256", "x": HOLDER_X, "y": HOLDER_Y
    }));
    let strict = PublicKey::from_jwk(&with_alg).expect("the same key with its alg");
    assert_eq!(thumbprint(&key), thumbprint(&strict));
}
