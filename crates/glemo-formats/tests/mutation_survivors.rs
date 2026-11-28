//! Tests that were added because a mutant of `cargo mutants` survived: each names the behaviour that the mutant changed.

use glemo_formats::FormatError;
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
            "protected header carries x5c, jku or jwk",
        ),
        (
            FormatError::CritUnsupported,
            "protected header lists an unsupported critical parameter",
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
