//! Tests that were added because a mutant of `cargo mutants` survived: each names the behaviour that the mutant changed.

mod common;

use common::{b64_decode, ec_jwk};
use glemo_verify_core::sig::{PublicKey, SigError};

#[test]
fn every_signature_error_has_its_own_message() {
    for (error, message) in [
        (SigError::KeyMalformed, "not a well-formed public key"),
        (SigError::KeyUnsupported, "key type or curve not supported"),
        (SigError::KeyPrivate, "the key carries private key material"),
        (
            SigError::KeyUse,
            "the key is not for signature verification",
        ),
        (
            SigError::AlgMismatch,
            "the algorithm of the key differs from the algorithm of the signature",
        ),
        (
            SigError::KidMismatch,
            "the kid is not the thumbprint of the key",
        ),
        (SigError::Invalid, "invalid signature"),
        (
            SigError::HighS,
            "ES256 signature with s above half the group order",
        ),
    ] {
        assert_eq!(error.to_string(), message);
    }
}

#[test]
fn a_public_key_is_shown_by_its_algorithm_and_thumbprint_and_never_by_its_coordinates() {
    let x = "f83OJ3D2xF1Bg8vub9tLe1gHMzV76e8Tus9uPHvRVEU";
    let y = "x_FEzRu9m36HLN_tue659LNpXW6pCyStikYjKIWI5a0";
    let key = PublicKey::from_jwk(&ec_jwk(&b64_decode(x), &b64_decode(y))).expect("a key");
    let shown = format!("{key:?}");
    assert!(shown.starts_with("PublicKey {"), "{shown}");
    assert!(shown.contains("Es256"), "{shown}");
    assert!(shown.contains("thumbprint"), "{shown}");
    assert!(!shown.contains(x) && !shown.contains(y), "{shown}");
}
