//! The Key Binding JWT of RFC 9901 section 4.3 as the receipt profile reads it: a strict compact JWS whose every
//! rejection is `E_KB_JWT`.
//!
//! The accepted examples are the Key Binding JWTs printed in sections 5.2, 8.2 and 8.3 and in Appendices A.3 and A.4 of
//! RFC 9901. Every rejected input is
//! built here from fixed, public strings and differs from an accepted one in a single respect.

extern crate alloc;

use alloc::collections::{BTreeMap, BTreeSet};
use base64ct::{Base64UrlUnpadded, Encoding};
use glemo_formats::json::Value;
use glemo_formats::kb_jwt::{KbJwt, KbJwtReason, MAX_KB_JWT_BYTES};
use glemo_formats::{Code, FormatError};

const RFC_9901_SECTION_5_2: &str = "eyJhbGciOiAiRVMyNTYiLCAidHlwIjogImtiK2p3dCJ9.eyJub25jZSI6ICIxMjM0NTY3ODkwIiwgImF1ZCI6ICJodHRwczovL3ZlcmlmaWVyLmV4YW1wbGUub3JnIiwgImlhdCI6IDE3NDg1MzcyNDQsICJzZF9oYXNoIjogIjBfQWYtMkItRWhMV1g1eWRoX3cyeHp3bU82aU02NkJfMlFDRWFuSTRmVVkifQ.T3SIus2OidNl41nmVkTZVCKKhOAX97aOldMyHFiYjHm261eLiJ1YiuONFiMN8QlCmYzDlBLAdPvrXh52KaLgUQ";
const RFC_9901_APPENDIX_A: &str = "eyJhbGciOiAiRVMyNTYiLCAidHlwIjogImtiK2p3dCJ9.eyJub25jZSI6ICIxMjM0NTY3ODkwIiwgImF1ZCI6ICJodHRwczovL3ZlcmlmaWVyLmV4YW1wbGUub3JnIiwgImlhdCI6IDE3NDg1MzcyNDQsICJzZF9oYXNoIjogIlBqTVlmTTA3VmJKZE14TElsdXZSTmI4OEpGbGpTWDRuLUc0M1VjX0JTUk0ifQ.f3TeS_1BWEG78EbIJRh5wgv8nYumk7euzu6xgbgpNB4pbQQqgRPWK-vQjlhhgU1EFGZ9LFakFX_0mgul1G_3mw";

const RFC_9901_SECTION_8_2: &str = "eyJhbGciOiAiRVMyNTYiLCAidHlwIjogImtiK2p3dCJ9.eyJub25jZSI6ICIxMjM0NTY3ODkwIiwgImF1ZCI6ICJodHRwczovL3ZlcmlmaWVyLmV4YW1wbGUub3JnIiwgImlhdCI6IDE3NDg1MzcyNDQsICJzZF9oYXNoIjogIlZqdFBzZ1pwUVRSeEtKdkRwU0otblhsWktFOVo5TGdENEZ5Q3d3b05NUncifQ.GrDvJ2jhYNmUvqdwVEIrxeTFEuI5qKSM7I6P95JmA6Wko-FBB5vPGQn0wvmdgjLCE2iDRh1r82zchjmABQ3V8w";
const RFC_9901_SECTION_8_3: &str = "eyJhbGciOiAiRVMyNTYiLCAidHlwIjogImtiK2p3dCJ9.eyJub25jZSI6ICIxMjM0NTY3ODkwIiwgImF1ZCI6ICJodHRwczovL3ZlcmlmaWVyLmV4YW1wbGUub3JnIiwgImlhdCI6IDE3NDg1MzcyNDQsICJzZF9oYXNoIjogInFieUlXUDNwaFZneEVzRFJpd2R3OVc2QkozZHhpUEx1bWNZcFBidTRFYjgifQ.VyZqxaVHh1XE6M-kuax_7Laq42uFDrx17lLG2jluyKgy_PqC85z4DVpISdMZDdSANGs-0zN2N7xnM-E1Pg0sOw";
const RFC_9901_APPENDIX_A_4: &str = "eyJhbGciOiAiRVMyNTYiLCAidHlwIjogImtiK2p3dCJ9.eyJub25jZSI6ICIxMjM0NTY3ODkwIiwgImF1ZCI6ICJodHRwczovL3ZlcmlmaWVyLmV4YW1wbGUub3JnIiwgImlhdCI6IDE3NDg1MzcyNDQsICJzZF9oYXNoIjogIklvV1VIOTFsbGYzWEVybDQyYlEzc3hfNTNWMW8xdWpDejA4aERxSEs3RGsifQ.n0vzyIwCFMDVauEaeJIWEKZZchxXMpXTQewHgAkARbOSZxB09IbXXtHfpoGqO_BtNFN2lShJEIQBGyc-XpHigA";

const SD_HASH: &str = "0_Af-2B-EhLWX5ydh_w2xzwmO6iM66B_2QCEanI4fUY";
const HEADER: &str = r#"{"alg":"ES256","typ":"kb+jwt"}"#;
const PAYLOAD: &str = r#"{"iat":1748537244,"aud":"https://verifier.example.org","nonce":"1234567890","sd_hash":"0_Af-2B-EhLWX5ydh_w2xzwmO6iM66B_2QCEanI4fUY"}"#;

fn b64(bytes: &[u8]) -> String {
    Base64UrlUnpadded::encode_string(bytes)
}

fn signature() -> String {
    b64(&[0x5a; 64])
}

fn build(header: &str, payload: &str) -> String {
    format!(
        "{}.{}.{}",
        b64(header.as_bytes()),
        b64(payload.as_bytes()),
        signature()
    )
}

fn with_payload(payload: &str) -> String {
    build(HEADER, payload)
}

fn with_header(header: &str) -> String {
    build(header, PAYLOAD)
}

fn payload_without(name: &str) -> String {
    let Value::Object(mut members) =
        glemo_formats::json::parse(PAYLOAD.as_bytes()).expect("a payload")
    else {
        panic!("an object");
    };
    members.remove(name);
    let members: Vec<String> = members
        .iter()
        .map(|(key, value)| match value {
            Value::String(text) => format!("\"{key}\":\"{text}\""),
            Value::Int(number) => format!("\"{key}\":{}", number.get()),
            other => panic!("unexpected {other:?}"),
        })
        .collect();
    format!("{{{}}}", members.join(","))
}

fn payload_with(extra: &str) -> String {
    format!(
        r#"{{"iat":1748537244,"aud":"https://verifier.example.org","nonce":"1234567890","sd_hash":"{SD_HASH}",{extra}}}"#
    )
}

fn header_with(extra: &str) -> String {
    format!(r#"{{"alg":"ES256","typ":"kb+jwt",{extra}}}"#)
}

#[track_caller]
fn rejects(text: &str, reason: KbJwtReason) {
    let error = KbJwt::parse(text).expect_err("the text is rejected");
    assert_eq!(error, FormatError::KbJwt(reason), "{text}");
    assert_eq!(error.code(), Code::KbJwt);
    assert_eq!(error.code().as_str(), "E_KB_JWT");
    assert!(error.to_string().starts_with("key binding JWT"), "{error}");
}

#[track_caller]
fn accepts(text: &str) -> KbJwt {
    KbJwt::parse(text).unwrap_or_else(|error| panic!("{text}: {error}"))
}

fn sd_hash_bytes() -> [u8; 32] {
    Base64UrlUnpadded::decode_vec(SD_HASH)
        .expect("a hash")
        .try_into()
        .expect("32 bytes")
}

#[test]
fn parses_the_key_binding_jwt_of_rfc_9901_section_5_2() {
    let token = accepts(RFC_9901_SECTION_5_2);
    assert_eq!(token.iat, 1_748_537_244);
    assert_eq!(token.aud, "https://verifier.example.org");
    assert_eq!(token.nonce, "1234567890");
    assert_eq!(token.sd_hash, sd_hash_bytes());
    assert_eq!(token.exp, None);
    assert_eq!(token.nbf, None);
    assert_eq!(token.header_jwk(), None);
    let (signing_input, signature) = RFC_9901_SECTION_5_2.rsplit_once('.').expect("three parts");
    assert_eq!(token.signing_input(), signing_input.as_bytes());
    assert_eq!(
        token.signature(),
        Base64UrlUnpadded::decode_vec(signature).expect("a signature")
    );
    assert_eq!(token.signature().len(), 64);
}

#[test]
fn parses_the_key_binding_jwt_of_rfc_9901_appendix_a_3() {
    let token = accepts(RFC_9901_APPENDIX_A);
    assert_eq!(token.iat, 1_748_537_244);
    assert_eq!(token.aud, "https://verifier.example.org");
    assert_eq!(token.nonce, "1234567890");
    assert_eq!(
        token.sd_hash.as_slice(),
        Base64UrlUnpadded::decode_vec("PjMYfM07VbJdMxLIluvRNb88JFljSX4n-G43Uc_BSRM")
            .expect("a hash")
    );
}

#[test]
fn parses_the_key_binding_jwts_of_rfc_9901_sections_8_2_and_8_3_and_appendix_a_4() {
    for (text, sd_hash) in [
        (
            RFC_9901_SECTION_8_2,
            "VjtPsgZpQTRxKJvDpSJ-nXlZKE9Z9LgD4FyCwwoNMRw",
        ),
        (
            RFC_9901_SECTION_8_3,
            "qbyIWP3phVgxEsDRiwdw9W6BJ3dxiPLumcYpPbu4Eb8",
        ),
        (
            RFC_9901_APPENDIX_A_4,
            "IoWUH91llf3XErl42bQ3sx_53V1o1ujCz08hDqHK7Dk",
        ),
    ] {
        let token = accepts(text);
        assert_eq!(token.iat, 1_748_537_244);
        assert_eq!(token.aud, "https://verifier.example.org");
        assert_eq!(token.nonce, "1234567890");
        assert_eq!(
            token.sd_hash.as_slice(),
            Base64UrlUnpadded::decode_vec(sd_hash).expect("a hash")
        );
        assert_eq!(
            (token.exp, token.nbf, token.header_jwk()),
            (None, None, None)
        );
        assert_eq!(token.signature().len(), 64);
        let (signing_input, _) = text.rsplit_once('.').expect("three parts");
        assert_eq!(token.signing_input(), signing_input.as_bytes());
    }
}

#[test]
fn rejects_a_fractional_iat_because_the_payload_follows_the_profile_json() {
    for iat in ["1748537244.5", "1748537244.0", "1.7485372445e9"] {
        let payload = format!(
            r#"{{"iat":{iat},"aud":"https://verifier.example.org","nonce":"1234567890","sd_hash":"{SD_HASH}"}}"#
        );
        rejects(&with_payload(&payload), KbJwtReason::Number);
    }
}

#[test]
fn rejects_a_non_integer_in_a_claim_the_parser_does_not_read() {
    for value in [
        "1.5",
        "0.0",
        "1e2",
        "[0.5]",
        r#"{"a":[1,2.5]}"#,
        "9007199254740992",
    ] {
        rejects(
            &with_payload(&payload_with(&format!(r#""x":{value}"#))),
            KbJwtReason::Number,
        );
        rejects(
            &with_header(&header_with(&format!(r#""x":{value}"#))),
            KbJwtReason::Number,
        );
    }
}

#[test]
fn reads_exp_nbf_and_the_header_key() {
    let jwk = r#""jwk":{"kty":"EC","crv":"P-256","x":"TCAER19Zvu3OHF4j4W4vfSVoHIP1ILilDls7vCeGemc","y":"ZxjiWWbZMQGHVWKVQ4hbSIirsVfuecCE6t4jT9F2HZQ"}"#;
    let token = accepts(&build(
        &header_with(jwk),
        &payload_with(r#""exp":1748537544,"nbf":1748537244"#),
    ));
    assert_eq!(token.exp, Some(1_748_537_544));
    assert_eq!(token.nbf, Some(1_748_537_244));
    let key = token.header_jwk().expect("a header key");
    assert_eq!(key.get("kty"), Some(&Value::String("EC".into())));
    assert_eq!(key.get("crv"), Some(&Value::String("P-256".into())));
    assert_eq!(key.len(), 4);
}

#[test]
fn ignores_header_parameters_and_claims_it_does_not_define() {
    let token = accepts(&build(
        &header_with(r#""kid":"holder-1","x5t#S256":"abc","extra":[1,{"a":null}]"#),
        &payload_with(r#""jti":"x","extra":{"deep":[true,false,null]}"#),
    ));
    assert_eq!(token.nonce, "1234567890");
    assert_eq!(token.header_jwk(), None);
}

#[test]
fn accepts_the_largest_text_and_rejects_one_more_group_of_characters() {
    let build_with =
        |pad: usize| with_payload(&payload_with(&format!(r#""pad":"{}""#, "x".repeat(pad))));
    let mut pad = 0;
    while build_with(pad + 1).len() <= MAX_KB_JWT_BYTES {
        pad += 1;
    }
    let largest = build_with(pad);
    assert!(largest.len() <= MAX_KB_JWT_BYTES);
    accepts(&largest);
    let next = build_with(pad + 3);
    assert!(next.len() > MAX_KB_JWT_BYTES);
    rejects(&next, KbJwtReason::TooLarge);
}

#[test]
fn rejects_text_over_16_kib_before_looking_at_its_structure() {
    assert_eq!(MAX_KB_JWT_BYTES, 16 * 1024);
    rejects(&"a".repeat(MAX_KB_JWT_BYTES + 1), KbJwtReason::TooLarge);
    rejects(&"a.".repeat(MAX_KB_JWT_BYTES), KbJwtReason::TooLarge);
    rejects(&"a".repeat(MAX_KB_JWT_BYTES), KbJwtReason::Parts);
    let valid_prefix = format!("{RFC_9901_SECTION_5_2}{}", "A".repeat(MAX_KB_JWT_BYTES));
    rejects(&valid_prefix, KbJwtReason::TooLarge);
}

#[test]
fn rejects_two_or_four_parts() {
    let (signing_input, _) = RFC_9901_SECTION_5_2.rsplit_once('.').expect("three parts");
    rejects(signing_input, KbJwtReason::Parts);
    rejects(
        &format!("{RFC_9901_SECTION_5_2}.{}", signature()),
        KbJwtReason::Parts,
    );
    rejects(&format!("{RFC_9901_SECTION_5_2}."), KbJwtReason::Parts);
    rejects("", KbJwtReason::Parts);
    rejects("a", KbJwtReason::Parts);
    rejects(&RFC_9901_SECTION_5_2.replace('.', "~"), KbJwtReason::Parts);
}

#[test]
fn rejects_an_empty_part() {
    let header = b64(HEADER.as_bytes());
    let payload = b64(PAYLOAD.as_bytes());
    let signature = signature();
    rejects(&format!(".{payload}.{signature}"), KbJwtReason::EmptyPart);
    rejects(&format!("{header}..{signature}"), KbJwtReason::EmptyPart);
    rejects(&format!("{header}.{payload}."), KbJwtReason::EmptyPart);
    rejects("..", KbJwtReason::EmptyPart);
}

#[test]
fn rejects_base64url_that_is_not_canonical_and_unpadded() {
    let header = b64(HEADER.as_bytes());
    let payload = b64(PAYLOAD.as_bytes());
    let signature = signature();
    for padding in ["=", "==", "==="] {
        rejects(
            &format!("{header}{padding}.{payload}.{signature}"),
            KbJwtReason::Encoding,
        );
        rejects(
            &format!("{header}.{payload}{padding}.{signature}"),
            KbJwtReason::Encoding,
        );
        rejects(
            &format!("{header}.{payload}.{signature}{padding}"),
            KbJwtReason::Encoding,
        );
    }
    rejects(
        &format!("{header}.{payload}.{}+", &signature[..signature.len() - 1]),
        KbJwtReason::Encoding,
    );
    rejects(
        &format!("{header}.{payload}.{}/", &signature[..signature.len() - 1]),
        KbJwtReason::Encoding,
    );
}

#[test]
fn rejects_base64url_with_non_zero_trailing_bits() {
    let zero_signature = b64(&[0_u8; 64]);
    assert!(zero_signature.ends_with('A'));
    let header = b64(HEADER.as_bytes());
    let payload = b64(PAYLOAD.as_bytes());
    accepts(&format!("{header}.{payload}.{zero_signature}"));
    let altered = format!("{}B", &zero_signature[..zero_signature.len() - 1]);
    rejects(
        &format!("{header}.{payload}.{altered}"),
        KbJwtReason::Encoding,
    );
}

#[test]
fn rejects_whitespace_around_and_inside_the_text() {
    for text in [
        format!(" {RFC_9901_SECTION_5_2}"),
        format!("{RFC_9901_SECTION_5_2} "),
        format!("{RFC_9901_SECTION_5_2}\n"),
        format!("{RFC_9901_SECTION_5_2}\r\n"),
        format!("\n{RFC_9901_SECTION_5_2}"),
        format!("\t{RFC_9901_SECTION_5_2}"),
        RFC_9901_SECTION_5_2.replacen('.', " .", 1),
        RFC_9901_SECTION_5_2.replacen('.', ".\n", 1),
        format!("{}\u{a0}", RFC_9901_SECTION_5_2),
    ] {
        rejects(&text, KbJwtReason::Encoding);
    }
}

#[test]
fn rejects_a_header_or_a_payload_that_is_not_an_object() {
    for value in [
        "[]",
        r#""kb+jwt""#,
        "null",
        "1",
        "true",
        r#"[{"typ":"kb+jwt"}]"#,
    ] {
        rejects(&with_header(value), KbJwtReason::NotObject);
        rejects(&with_payload(value), KbJwtReason::NotObject);
    }
}

#[test]
fn rejects_text_that_is_not_json() {
    for value in [
        "{",
        "{}}",
        "{\"a\":}",
        "{'a':1}",
        "\u{feff}{}",
        "{} {}",
        "{\"a\":1,}",
    ] {
        rejects(&with_header(value), KbJwtReason::Json);
        rejects(&with_payload(value), KbJwtReason::Json);
    }
}

#[test]
fn rejects_bytes_that_are_not_utf_8_once_decoded() {
    let header = b64(HEADER.as_bytes());
    let payload = b64(PAYLOAD.as_bytes());
    let signature = signature();
    let invalid = b64(b"{\"alg\":\"ES256\",\"typ\":\"kb+jwt\",\"x\":\"\xff\"}");
    rejects(
        &format!("{invalid}.{payload}.{signature}"),
        KbJwtReason::Json,
    );
    let invalid = b64(b"{\"iat\":1,\"aud\":\"\xc3\x28\"}");
    rejects(
        &format!("{header}.{invalid}.{signature}"),
        KbJwtReason::Json,
    );
}

#[test]
fn rejects_duplicate_keys_in_the_header_and_the_payload() {
    rejects(
        &with_header(r#"{"alg":"ES256","typ":"kb+jwt","typ":"kb+jwt"}"#),
        KbJwtReason::DuplicateKey,
    );
    rejects(
        &with_header(r#"{"alg":"none","alg":"ES256","typ":"kb+jwt"}"#),
        KbJwtReason::DuplicateKey,
    );
    rejects(
        &with_payload(&payload_with(r#""aud":"https://evil.example.org""#)),
        KbJwtReason::DuplicateKey,
    );
    rejects(
        &with_payload(&payload_with(r#""x":{"a":1,"a":2}"#)),
        KbJwtReason::DuplicateKey,
    );
}

#[test]
fn rejects_json_nested_deeper_than_the_profile_allows() {
    let deep = format!("{}1{}", "[".repeat(40), "]".repeat(40));
    rejects(
        &with_payload(&payload_with(&format!(r#""x":{deep}"#))),
        KbJwtReason::Json,
    );
    rejects(
        &with_header(&header_with(&format!(r#""x":{deep}"#))),
        KbJwtReason::Json,
    );
    let objects = format!("{}1{}", r#"{"a":"#.repeat(40), "}".repeat(40));
    rejects(
        &with_payload(&payload_with(&format!(r#""x":{objects}"#))),
        KbJwtReason::Json,
    );
}

#[test]
fn rejects_a_missing_or_wrong_typ() {
    rejects(&with_header(r#"{"alg":"ES256"}"#), KbJwtReason::Typ);
    for typ in [
        r#""JWT""#,
        r#""KB+JWT""#,
        r#""kb+jwt ""#,
        r#""application/kb+jwt""#,
        r#""dc+sd-jwt""#,
        r#""glemo-receipt+jwt""#,
        r#""""#,
        "null",
        "1",
        r#"["kb+jwt"]"#,
    ] {
        rejects(
            &with_header(&format!(r#"{{"alg":"ES256","typ":{typ}}}"#)),
            KbJwtReason::Typ,
        );
    }
}

#[test]
fn rejects_every_alg_but_es256() {
    rejects(&with_header(r#"{"typ":"kb+jwt"}"#), KbJwtReason::Alg);
    for alg in [
        r#""none""#,
        r#""None""#,
        r#""NONE""#,
        r#""ES384""#,
        r#""ES512""#,
        r#""EdDSA""#,
        r#""HS256""#,
        r#""RS256""#,
        r#""PS256""#,
        r#""es256""#,
        r#""ES256 ""#,
        r#""""#,
        "null",
        "256",
        r#"["ES256"]"#,
    ] {
        rejects(
            &with_header(&format!(r#"{{"alg":{alg},"typ":"kb+jwt"}}"#)),
            KbJwtReason::Alg,
        );
    }
}

#[test]
fn rejects_crit_whatever_it_lists() {
    for crit in [
        "[]",
        r#"["exp"]"#,
        r#"["b64"]"#,
        r#"["unknown"]"#,
        "null",
        r#""exp""#,
        "1",
    ] {
        rejects(
            &with_header(&header_with(&format!(r#""crit":{crit}"#))),
            KbJwtReason::Crit,
        );
    }
}

#[test]
fn rejects_the_unencoded_payload_option_and_remote_key_references() {
    for member in [
        r#""b64":false"#,
        r#""b64":true"#,
        r#""b64":"false""#,
        r#""x5c":["MIIB"]"#,
        r#""x5u":"https://holder.example.org/key.pem""#,
        r#""jku":"https://holder.example.org/jwks.json""#,
    ] {
        rejects(
            &with_header(&header_with(member)),
            KbJwtReason::HeaderForbidden,
        );
    }
}

#[test]
fn rejects_a_header_key_that_is_not_an_object() {
    for jwk in ["null", r#""key""#, "[]", "1", "true"] {
        rejects(
            &with_header(&header_with(&format!(r#""jwk":{jwk}"#))),
            KbJwtReason::HeaderJwk,
        );
    }
    let token = accepts(&with_header(&header_with(r#""jwk":{}"#)));
    assert_eq!(token.header_jwk().map(BTreeMap::len), Some(0));
}

#[test]
fn rejects_a_signature_that_is_not_64_bytes() {
    let header = b64(HEADER.as_bytes());
    let payload = b64(PAYLOAD.as_bytes());
    for length in [1, 32, 63, 65, 96, 128] {
        let signature = b64(&vec![0x5a; length]);
        rejects(
            &format!("{header}.{payload}.{signature}"),
            KbJwtReason::Signature,
        );
    }
    accepts(&format!("{header}.{payload}.{}", b64(&[0xff; 64])));
}

#[test]
fn rejects_a_missing_iat_aud_nonce_or_sd_hash() {
    rejects(&with_payload(&payload_without("iat")), KbJwtReason::Iat);
    rejects(&with_payload(&payload_without("aud")), KbJwtReason::Aud);
    rejects(&with_payload(&payload_without("nonce")), KbJwtReason::Nonce);
    rejects(
        &with_payload(&payload_without("sd_hash")),
        KbJwtReason::SdHash,
    );
    rejects(&with_payload("{}"), KbJwtReason::Iat);
}

#[test]
fn rejects_an_aud_that_is_not_one_string() {
    for aud in [
        r#"["https://verifier.example.org"]"#,
        r#"["https://verifier.example.org","https://other.example.org"]"#,
        "[]",
        "null",
        "1",
        "true",
        r#"{"aud":"https://verifier.example.org"}"#,
    ] {
        let payload = format!(
            r#"{{"iat":1748537244,"aud":{aud},"nonce":"1234567890","sd_hash":"{SD_HASH}"}}"#
        );
        rejects(&with_payload(&payload), KbJwtReason::Aud);
    }
}

#[test]
fn rejects_a_nonce_that_is_not_a_string() {
    for nonce in ["1234567890", "null", r#"["1234567890"]"#, "true"] {
        let payload = format!(
            r#"{{"iat":1748537244,"aud":"https://verifier.example.org","nonce":{nonce},"sd_hash":"{SD_HASH}"}}"#
        );
        rejects(&with_payload(&payload), KbJwtReason::Nonce);
    }
}

#[test]
fn rejects_an_iat_that_is_not_a_non_negative_integer() {
    for (iat, reason) in [
        (r#""1748537244""#, KbJwtReason::Iat),
        ("null", KbJwtReason::Iat),
        ("true", KbJwtReason::Iat),
        ("[1748537244]", KbJwtReason::Iat),
        ("-1", KbJwtReason::Iat),
        ("-1748537244", KbJwtReason::Iat),
        ("1748537244.5", KbJwtReason::Number),
        ("1748537244.0", KbJwtReason::Number),
        ("1.748537244e9", KbJwtReason::Number),
        ("17485372440e-1", KbJwtReason::Number),
        ("-0", KbJwtReason::Number),
        ("9007199254740992", KbJwtReason::Number),
        ("9223372036854775807", KbJwtReason::Number),
        ("9223372036854775808", KbJwtReason::Number),
        ("18446744073709551616", KbJwtReason::Number),
        ("99999999999999999999999999", KbJwtReason::Number),
    ] {
        let payload = format!(
            r#"{{"iat":{iat},"aud":"https://verifier.example.org","nonce":"1234567890","sd_hash":"{SD_HASH}"}}"#
        );
        rejects(&with_payload(&payload), reason);
    }
    let payload = format!(r#"{{"iat":0,"aud":"a","nonce":"n","sd_hash":"{SD_HASH}"}}"#);
    assert_eq!(accepts(&with_payload(&payload)).iat, 0);
    let payload =
        format!(r#"{{"iat":9007199254740991,"aud":"a","nonce":"n","sd_hash":"{SD_HASH}"}}"#);
    assert_eq!(accepts(&with_payload(&payload)).iat, 9_007_199_254_740_991);
}

#[test]
fn rejects_an_exp_or_nbf_of_the_wrong_type() {
    for (name, reason) in [("exp", KbJwtReason::Exp), ("nbf", KbJwtReason::Nbf)] {
        for value in [
            r#""1748537544""#,
            "null",
            "true",
            "[1748537544]",
            r#"{"v":1}"#,
            "-1",
            "1748537544.5",
            "1e9",
            "9223372036854775808",
        ] {
            let reason = match value {
                "1748537544.5" | "1e9" | "9223372036854775808" => KbJwtReason::Number,
                _ => reason,
            };
            rejects(
                &with_payload(&payload_with(&format!(r#""{name}":{value}"#))),
                reason,
            );
        }
    }
}

#[test]
fn rejects_an_sd_hash_that_is_not_base64url_of_32_bytes() {
    let thirty_one = b64(&[7_u8; 31]);
    let thirty_three = b64(&[7_u8; 33]);
    let sixty_four = b64(&[7_u8; 64]);
    let padded = format!("{SD_HASH}=");
    let standard = SD_HASH.replace('-', "+").replace('_', "/");
    assert_ne!(standard, SD_HASH);
    let non_canonical = format!("{}B", &SD_HASH[..SD_HASH.len() - 1]);
    assert_eq!(non_canonical.len(), 43);
    for hash in [
        r#""""#.to_owned(),
        format!("\"{thirty_one}\""),
        format!("\"{thirty_three}\""),
        format!("\"{sixty_four}\""),
        format!("\"{padded}\""),
        format!("\"{standard}\""),
        format!("\"{non_canonical}\""),
        format!("\" {SD_HASH}\""),
        format!("\"{SD_HASH}\\n\""),
        "null".to_owned(),
        "1".to_owned(),
        format!("[\"{SD_HASH}\"]"),
    ] {
        let payload = format!(
            r#"{{"iat":1748537244,"aud":"https://verifier.example.org","nonce":"1234567890","sd_hash":{hash}}}"#
        );
        rejects(&with_payload(&payload), KbJwtReason::SdHash);
    }
}

#[test]
fn reports_the_first_defect_in_a_fixed_order() {
    let header = b64(HEADER.as_bytes());
    let payload = b64(PAYLOAD.as_bytes());
    rejects(&format!("{header}.{payload}"), KbJwtReason::Parts);
    rejects(&format!("{header}..!"), KbJwtReason::EmptyPart);
    rejects(&format!("{header}.{payload}.!"), KbJwtReason::Encoding);
    let bad_header = with_header(r#"{"alg":"none","typ":"JWT","crit":[]}"#);
    rejects(&bad_header, KbJwtReason::Typ);
}

#[test]
fn describes_each_reason_and_maps_it_to_the_registry_code() {
    let reasons = [
        KbJwtReason::TooLarge,
        KbJwtReason::Parts,
        KbJwtReason::EmptyPart,
        KbJwtReason::Encoding,
        KbJwtReason::Json,
        KbJwtReason::DuplicateKey,
        KbJwtReason::Number,
        KbJwtReason::NotObject,
        KbJwtReason::Typ,
        KbJwtReason::Alg,
        KbJwtReason::Crit,
        KbJwtReason::HeaderForbidden,
        KbJwtReason::HeaderJwk,
        KbJwtReason::Signature,
        KbJwtReason::Iat,
        KbJwtReason::Aud,
        KbJwtReason::Nonce,
        KbJwtReason::SdHash,
        KbJwtReason::Exp,
        KbJwtReason::Nbf,
    ];
    let mut seen = BTreeSet::new();
    for reason in reasons {
        let error = FormatError::KbJwt(reason);
        assert_eq!(error.code(), Code::KbJwt);
        let text = error.to_string();
        assert!(text.starts_with("key binding JWT"), "{text}");
        assert!(seen.insert(text), "two reasons share a description");
    }
}

#[test]
fn never_panics_on_truncations_and_single_byte_changes_of_a_valid_text() {
    let text = RFC_9901_SECTION_5_2.as_bytes();
    for end in 0..=text.len() {
        let Ok(prefix) = core::str::from_utf8(&text[..end]) else {
            continue;
        };
        let _ = KbJwt::parse(prefix);
    }
    for index in 0..text.len() {
        for byte in [b'.', b'=', b'A', b'-', b'_', b' ', 0, 0x7f] {
            let mut changed = text.to_vec();
            changed[index] = byte;
            if let Ok(changed) = core::str::from_utf8(&changed) {
                let _ = KbJwt::parse(changed);
            }
        }
    }
}
