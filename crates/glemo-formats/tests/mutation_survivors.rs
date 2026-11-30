//! Tests that were added because a mutant of `cargo mutants` survived: each names the behaviour that the mutant changed.

use base64ct::{Base64UrlUnpadded, Encoding};
use glemo_formats::FormatError;
use glemo_formats::envelope::Envelope;
use glemo_formats::header::Alg;

#[test]
fn every_format_error_has_its_own_message() {
    for (error, message) in [
        (FormatError::Base64, "not canonical unpadded base64url"),
        (FormatError::Json, "malformed JSON"),
        (FormatError::DuplicateKey, "duplicate object key"),
        (FormatError::NotInteger, "number is not an integer"),
        (
            FormatError::IntegerRange,
            "integer outside the range -(2^53 - 1) to 2^53 - 1",
        ),
        (
            FormatError::NotCanonical,
            "JSON is not in RFC 8785 canonical form",
        ),
        (
            FormatError::Parse,
            "not a JWS JSON General Serialization object",
        ),
        (FormatError::Size, "object is larger than 256 KiB"),
        (
            FormatError::Typ,
            "protected header typ or cty is not the receipt value",
        ),
        (
            FormatError::AlgNotAllowed,
            "protected header alg is not in the closed list",
        ),
        (
            FormatError::HeaderForbidden,
            "a header carries x5c, jku or jwk",
        ),
        (
            FormatError::CritUnsupported,
            "a header carries a crit member the profile does not accept",
        ),
    ] {
        assert_eq!(error.to_string(), message);
    }
}

#[test]
fn an_algorithm_is_displayed_by_its_jose_name() {
    for (alg, name) in [
        (Alg::Es256, "ES256"),
        (Alg::MlDsa65, "ML-DSA-65"),
        (Alg::EdDsa, "EdDSA"),
    ] {
        assert_eq!(alg.to_string(), name);
        assert_eq!(name.parse::<Alg>(), Ok(alg));
    }
}

fn envelope_with_unprotected_header(second_header: &str, first_header: &str) -> String {
    let protected = Base64UrlUnpadded::encode_string(
        br#"{"alg":"ES256","cty":"glemo-receipt-claims+json","kid":"NzbLsXh8uDCcd-6MNwXF4W_7noWXFZAfHkxZsRGC9Xs","typ":"glemo-receipt+jwt"}"#,
    );
    let payload =
        Base64UrlUnpadded::encode_string(br#"{"jti":"01890a5d-ac96-774b-bcce-b302099a8057"}"#);
    let signature = Base64UrlUnpadded::encode_string(&[0xAA; 64]);
    format!(
        r#"{{"payload":"{payload}","signatures":[{{"protected":"{protected}","header":{first_header},"signature":"{signature}"}},{{"protected":"{protected}","header":{second_header},"signature":"{signature}"}}]}}"#
    )
}

#[test]
fn a_forbidden_header_member_is_named_without_saying_which_header() {
    for error in [FormatError::HeaderForbidden, FormatError::CritUnsupported] {
        let message = error.to_string();
        assert!(
            !message.contains("protected"),
            "{error:?} says `{message}`, but the member may be in an unprotected header"
        );
    }
    let forbidden =
        Envelope::parse(envelope_with_unprotected_header(r#"{"x5c":["MIIB"]}"#, "{}").as_bytes())
            .expect_err("x5c in the unprotected header of signature 1");
    assert_eq!(forbidden, FormatError::HeaderForbidden);
    assert_eq!(forbidden.to_string(), "a header carries x5c, jku or jwk");
    let critical =
        Envelope::parse(envelope_with_unprotected_header("{}", r#"{"crit":["b64"]}"#).as_bytes())
            .expect_err("crit in the unprotected header of signature 0");
    assert_eq!(critical, FormatError::CritUnsupported);
    assert_eq!(
        critical.to_string(),
        "a header carries a crit member the profile does not accept"
    );
}

/// A compact status list token whose `lst` is the base64url of `stream`.
fn status_token_with_stream(stream: &[u8]) -> String {
    let es_kid = Base64UrlUnpadded::encode_string(&[0x11; 32]);
    let header = format!(r#"{{"alg":"ES256","kid":"{es_kid}","typ":"statuslist+jwt"}}"#);
    let payload = format!(
        r#"{{"exp":1793620800,"iat":1793534400,"status_list":{{"bits":2,"lst":"{}"}},"sub":"https://status.example.test/l"}}"#,
        Base64UrlUnpadded::encode_string(stream)
    );
    format!(
        "{}.{}.{}",
        Base64UrlUnpadded::encode_string(header.as_bytes()),
        Base64UrlUnpadded::encode_string(payload.as_bytes()),
        Base64UrlUnpadded::encode_string(&[7; 64])
    )
}

#[test]
fn a_zlib_header_with_a_right_check_value_but_another_method_or_window_is_not_zlib() {
    use glemo_formats::status_list::{StatusListToken, StatusTokenReason};
    let with_check_value = |cmf: u8| {
        let rest = (u16::from(cmf) * 256).rem_euclid(31);
        [
            cmf,
            u8::try_from((31 - rest).rem_euclid(31)).expect("a byte"),
        ]
    };
    let rest = [0x03, 0x00, 0x00, 0x00, 0x00, 0x01];
    for (cmf, why) in [
        (0x79, "method 9 with a window of 32 KiB"),
        (0x80, "method 0 with a window of 64 KiB"),
        (0x88, "method 8 with a window of 64 KiB"),
        (0x8f, "method 15 with a window of 64 KiB"),
    ] {
        let mut stream = with_check_value(cmf).to_vec();
        stream.extend_from_slice(&rest);
        assert_eq!(
            StatusListToken::parse(status_token_with_stream(&stream).as_bytes())
                .expect("a token whose list is read later")
                .inflate(),
            Err(FormatError::StatusToken(StatusTokenReason::ListNotZlib)),
            "{why}"
        );
    }
}
