//! Trust bundles: the anchor, the chain of root signatures, versions and the clock of profile section 3.3.2, the key
//! checks of section 1.6 item 7 and section 3.1.2, and the lookups that receipt verification uses.
//!
//! Every bundle is signed with real ES256 and ML-DSA-65 keys derived from fixed public seeds.

mod common;

use common::bundle::{
    CANDIDATE_IAT, CURRENT_IAT, CURRENT_VERSION, LIFETIME, NOW, Roots, Sig, Signer, TYP, canonical,
    current, envelope, payload, payload_hash, signed,
};
use common::{b64, b64_decode, order_minus, rs};
use glemo_formats::Code;
use glemo_formats::claims::{AttestorRole, DEFAULT_MAX_SKEW};
use glemo_formats::header::Alg;
use glemo_formats::trust_bundle::Extensible;
use glemo_verify_core::sig::{Es256, SigError, SignatureBackend};
use glemo_verify_core::trust::{TrustBundle, TrustError};
use proptest::prelude::*;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::sync::LazyLock;

fn held() -> &'static TrustBundle {
    static HELD: LazyLock<TrustBundle> = LazyLock::new(|| {
        let (payload, bytes) = current();
        TrustBundle::from_anchor(&bytes, &payload_hash(&payload)).expect("the held bundle")
    });
    &HELD
}

fn next_payload() -> Value {
    payload(CURRENT_VERSION + 1, CANDIDATE_IAT, &Roots::new("a"))
}

fn next() -> Vec<u8> {
    signed(&next_payload(), &Roots::new("a"))
}

fn verify_at(bytes: &[u8], now: u64, historical: bool) -> Result<TrustBundle, TrustError> {
    TrustBundle::verify_chain(bytes, Some(held()), now, historical)
}

fn verify(bytes: &[u8]) -> Result<TrustBundle, TrustError> {
    verify_at(bytes, NOW, false)
}

fn rejection(bytes: &[u8]) -> (Code, String) {
    let error = verify(bytes).expect_err("the candidate is rejected");
    (error.code, error.path)
}

fn code(bytes: &[u8]) -> Code {
    rejection(bytes).0
}

fn with(mut value: Value, pointer: &str, new: Value) -> Value {
    *value.pointer_mut(pointer).expect("the member exists") = new;
    value
}

fn edited_signatures(bytes: &[u8], edit: impl FnOnce(&mut Vec<Value>)) -> Vec<u8> {
    let mut value: Value = serde_json::from_slice(bytes).expect("an envelope");
    edit(value["signatures"].as_array_mut().expect("signatures"));
    serde_json::to_vec(&value).expect("serializable")
}

fn edited_signature_bytes(bytes: &[u8], index: usize, edit: impl FnOnce(&mut Vec<u8>)) -> Vec<u8> {
    let mut value: Value = serde_json::from_slice(bytes).expect("an envelope");
    let text = value["signatures"][index]["signature"]
        .as_str()
        .expect("text");
    let mut raw = b64_decode(text);
    edit(&mut raw);
    value["signatures"][index]["signature"] = b64(&raw).into();
    serde_json::to_vec(&value).expect("serializable")
}

#[test]
fn an_anchor_is_accepted_only_against_its_pin() {
    let (held_payload, bytes) = current();
    let pin = payload_hash(&held_payload);
    let bundle = TrustBundle::from_anchor(&bytes, &pin).expect("the pinned bundle");
    assert_eq!(bundle.version(), CURRENT_VERSION);
    assert_eq!(
        (bundle.iat(), bundle.exp()),
        (CURRENT_IAT, CURRENT_IAT + LIFETIME)
    );
    assert_eq!(bundle.payload_hash(), pin);
    assert!(bundle.warnings().is_empty());

    let mut flipped = pin;
    flipped[31] ^= 1;
    let error = TrustBundle::from_anchor(&bytes, &flipped).expect_err("another pin");
    assert_eq!(error.code, Code::KeyUnknown);
    let other = payload_hash(&next_payload());
    assert_eq!(
        TrustBundle::from_anchor(&bytes, &other)
            .expect_err("another bundle's pin")
            .code,
        Code::KeyUnknown
    );
    assert_eq!(
        TrustBundle::from_anchor(&bytes, &[0; 32])
            .expect_err("a zero pin")
            .code,
        Code::KeyUnknown
    );
}

#[test]
fn an_anchor_must_be_signed_by_its_own_root_keys() {
    let (held_payload, _) = current();
    let pin = payload_hash(&held_payload);
    let forged = signed(&held_payload, &Roots::new("outsider"));
    assert_eq!(
        TrustBundle::from_anchor(&forged, &pin)
            .expect_err("outsider signatures")
            .code,
        Code::KeyUnknown
    );
    let es256_only = envelope(&held_payload, &[Sig::honest(&Roots::new("a").es256)]);
    assert_eq!(
        TrustBundle::from_anchor(&es256_only, &pin)
            .expect_err("one signature")
            .code,
        Code::SigPolicyUnmet
    );
    let (_, bytes) = current();
    let corrupt = edited_signature_bytes(&bytes, 1, |raw| raw[0] ^= 1);
    assert_eq!(
        TrustBundle::from_anchor(&corrupt, &pin)
            .expect_err("a corrupt signature")
            .code,
        Code::SigInvalid
    );
}

#[test]
fn an_anchor_is_not_checked_against_the_clock_until_it_is_used() {
    let bundle = held();
    let (iat, exp) = (bundle.iat(), bundle.exp());
    assert_eq!(bundle.check_clock(iat, false), Ok(None));
    assert_eq!(bundle.check_clock(exp - 1, false), Ok(None));
    let error = bundle.check_clock(exp, false).expect_err("expired");
    assert_eq!((error.code, error.path.as_str()), (Code::TimeExp, "/exp"));
    assert_eq!(bundle.check_clock(exp, true), Ok(Some(Code::BundleExpired)));
    assert_eq!(
        bundle.check_clock(exp + 10 * 365 * 86_400, true),
        Ok(Some(Code::BundleExpired))
    );
    assert_eq!(bundle.check_clock(iat - DEFAULT_MAX_SKEW, false), Ok(None));
    for historical in [false, true] {
        let error = bundle
            .check_clock(iat - DEFAULT_MAX_SKEW - 1, historical)
            .expect_err("issued in the future");
        assert_eq!(error.code, Code::TimeIatFuture);
    }
    let expired = verify_at(&next(), CANDIDATE_IAT + LIFETIME, true).expect("historical");
    assert_eq!(expired.check_clock(NOW, false), Ok(None));
}

#[test]
fn without_a_held_bundle_nothing_is_accepted() {
    let error = TrustBundle::verify_chain(&next(), None, NOW, false).expect_err("no anchor");
    assert_eq!(error.code, Code::KeyUnknown);
    let (_, bytes) = current();
    let error =
        TrustBundle::verify_chain(&bytes, None, NOW, true).expect_err("no trust on first use");
    assert_eq!(error.code, Code::KeyUnknown);
}

#[test]
fn a_candidate_signed_by_the_root_keys_is_accepted() {
    let accepted = verify(&next()).expect("a valid chain");
    assert_eq!(accepted.version(), CURRENT_VERSION + 1);
    assert_eq!(
        (accepted.iat(), accepted.exp()),
        (CANDIDATE_IAT, CANDIDATE_IAT + LIFETIME)
    );
    assert_eq!(accepted.payload_hash(), payload_hash(&next_payload()));
    assert!(accepted.warnings().is_empty());
    assert_eq!(accepted.claims().version, CURRENT_VERSION + 1);
    assert_eq!(accepted.claims().issuers[0].iss, "https://issuer.glemo.io");
}

#[test]
fn requires_both_root_signatures() {
    let roots = Roots::new("a");
    let payload = next_payload();
    let (es256, ml_dsa) = (Sig::honest(&roots.es256), Sig::honest(&roots.ml_dsa));
    assert_eq!(
        code(&envelope(&payload, &[Sig::honest(&roots.es256)])),
        Code::SigPolicyUnmet
    );
    assert_eq!(
        code(&envelope(&payload, &[Sig::honest(&roots.ml_dsa)])),
        Code::SigPolicyUnmet
    );
    assert_eq!(
        code(&envelope(
            &payload,
            &[Sig::honest(&roots.es256), Sig::honest(&roots.es256)]
        )),
        Code::SigPolicyUnmet
    );
    assert_eq!(
        code(&envelope(
            &payload,
            &[Sig::honest(&roots.ml_dsa), Sig::honest(&roots.ml_dsa)]
        )),
        Code::SigPolicyUnmet
    );
    assert_eq!(
        code(&envelope(
            &payload,
            &[es256, ml_dsa, Sig::honest(&roots.es256)]
        )),
        Code::SigPolicyUnmet
    );
    let extra = Roots::new("extra");
    assert_eq!(
        code(&envelope(
            &payload,
            &[
                Sig::honest(&roots.es256),
                Sig::honest(&roots.ml_dsa),
                Sig::honest(&extra.es256)
            ]
        )),
        Code::KeyUnknown
    );
    let eddsa = Sig {
        alg: "EdDSA".into(),
        ..Sig::honest(&roots.es256)
    };
    assert_eq!(
        code(&envelope(&payload, &[eddsa, Sig::honest(&roots.ml_dsa)])),
        Code::AlgNotAllowed
    );
    verify(&envelope(
        &payload,
        &[Sig::honest(&roots.ml_dsa), Sig::honest(&roots.es256)],
    ))
    .expect("the order of the signatures does not matter");
}

#[test]
fn both_root_signatures_must_verify() {
    let bytes = next();
    for (index, name) in [(0, "ES256"), (1, "ML-DSA-65")] {
        let flipped = edited_signature_bytes(&bytes, index, |raw| {
            let last = raw.len() - 1;
            raw[last] ^= 1;
        });
        assert_eq!(
            rejection(&flipped),
            (Code::SigInvalid, format!("/signatures/{index}")),
            "{name}"
        );
        let short = edited_signature_bytes(&bytes, index, |raw| raw.truncate(raw.len() - 1));
        assert_eq!(code(&short), Code::SigInvalid, "{name} truncated");
        let long = edited_signature_bytes(&bytes, index, |raw| raw.push(0));
        assert_eq!(code(&long), Code::SigInvalid, "{name} extended");
    }
    let swapped = edited_signatures(&bytes, |sigs| {
        let first = sigs[0]["signature"].take();
        let second = core::mem::replace(&mut sigs[1]["signature"], first);
        sigs[0]["signature"] = second;
    });
    assert_eq!(code(&swapped), Code::SigInvalid);
}

#[test]
fn an_es256_root_signature_with_a_high_s_is_rejected() {
    let high = edited_signature_bytes(&next(), 0, |raw| {
        let (r, s) = rs(raw);
        let flipped = order_minus(&s);
        raw.clear();
        raw.extend_from_slice(&r);
        raw.extend_from_slice(&flipped);
    });
    assert_eq!(code(&high), Code::SigHighS);
}

#[test]
fn a_signature_by_another_key_under_a_root_kid_is_invalid() {
    let roots = Roots::new("a");
    let imposter = Signer::es256("imposter");
    let forged = Sig {
        signer: &imposter,
        ..Sig::honest(&roots.es256)
    };
    assert_eq!(
        code(&envelope(
            &next_payload(),
            &[forged, Sig::honest(&roots.ml_dsa)]
        )),
        Code::SigInvalid
    );
}

#[test]
fn a_payload_changed_after_signing_fails_the_signatures() {
    let bytes = next();
    let other = signed(
        &payload(CURRENT_VERSION + 2, CANDIDATE_IAT, &Roots::new("a")),
        &Roots::new("a"),
    );
    let other: Value = serde_json::from_slice(&other).expect("an envelope");
    let mut value: Value = serde_json::from_slice(&bytes).expect("an envelope");
    value["payload"] = other["payload"].clone();
    assert_eq!(
        code(&serde_json::to_vec(&value).expect("serializable")),
        Code::SigInvalid
    );
}

#[test]
fn signed_by_keys_that_are_not_root_keys() {
    let payload = next_payload();
    let outsiders = Roots::new("outsider");
    assert_eq!(
        rejection(&signed(&payload, &outsiders)),
        (Code::KeyUnknown, "/signatures/0".into())
    );
    let mixed = envelope(
        &payload,
        &[
            Sig::honest(&Roots::new("a").es256),
            Sig::honest(&outsiders.ml_dsa),
        ],
    );
    assert_eq!(
        rejection(&mixed),
        (Code::KeyUnknown, "/signatures/1".into())
    );
    let issuer = [
        Signer::es256("issuer/es256"),
        Signer::ml_dsa("issuer/ml-dsa-65"),
    ];
    let by_issuer = envelope(
        &payload,
        &[Sig::honest(&issuer[0]), Sig::honest(&issuer[1])],
    );
    assert_eq!(
        code(&by_issuer),
        Code::KeyUnknown,
        "keys of another role are not root keys"
    );
}

#[test]
fn a_root_key_under_an_alg_other_than_its_own_is_an_alg_mismatch() {
    let roots = Roots::new("a");
    let payload = next_payload();
    let wrong = Sig {
        alg: "ML-DSA-65".into(),
        kid: roots.es256.kid.clone(),
        typ: TYP.into(),
        signer: &roots.ml_dsa,
    };
    assert_eq!(
        rejection(&envelope(&payload, &[Sig::honest(&roots.es256), wrong])),
        (Code::AlgMismatch, "/signatures/1".into())
    );
    let wrong = Sig {
        alg: "ES256".into(),
        kid: roots.ml_dsa.kid.clone(),
        typ: TYP.into(),
        signer: &roots.es256,
    };
    assert_eq!(
        code(&envelope(&payload, &[wrong, Sig::honest(&roots.ml_dsa)])),
        Code::AlgMismatch
    );
}

#[test]
fn the_version_must_increase() {
    let roots = Roots::new("a");
    for (version, accepted) in [
        (CURRENT_VERSION - 1, false),
        (CURRENT_VERSION, false),
        (0, false),
        (CURRENT_VERSION + 1, true),
        (CURRENT_VERSION + 1000, true),
        (9_007_199_254_740_991, true),
    ] {
        let bytes = signed(&payload(version, CANDIDATE_IAT, &roots), &roots);
        match verify(&bytes) {
            Ok(bundle) => assert!(accepted && bundle.version() == version, "{version}"),
            Err(error) => {
                assert!(!accepted, "{version}: {error}");
                assert_eq!(
                    (error.code, error.path.as_str()),
                    (Code::Replay, "/version")
                );
            }
        }
    }
}

#[test]
fn exp_at_most_90_days() {
    let roots = Roots::new("a");
    let sign = |exp: u64| {
        let payload = with(next_payload(), "/exp", exp.into());
        signed(&payload, &roots)
    };
    verify(&sign(CANDIDATE_IAT + LIFETIME)).expect("exactly 90 days");
    for exp in [
        CANDIDATE_IAT + LIFETIME + 1,
        CANDIDATE_IAT + 365 * 86_400,
        CANDIDATE_IAT,
        CANDIDATE_IAT - 1,
    ] {
        assert_eq!(
            rejection(&sign(exp)),
            (Code::Schema, "/exp".into()),
            "{exp}"
        );
    }
    let year = with(
        next_payload(),
        "/exp",
        (CANDIDATE_IAT + 365 * 86_400).into(),
    );
    assert_eq!(
        TrustBundle::verify_chain(&signed(&year, &roots), Some(held()), NOW, true)
            .expect_err("historical mode does not relax the lifetime")
            .code,
        Code::Schema
    );
}

#[test]
fn an_expired_bundle_is_fatal_in_operational_mode_and_a_warning_in_historical_mode() {
    let bytes = next();
    let exp = CANDIDATE_IAT + LIFETIME;
    verify_at(&bytes, exp - 1, false).expect("the last second");
    let error = verify_at(&bytes, exp, false).expect_err("expired at exp");
    assert_eq!((error.code, error.path.as_str()), (Code::TimeExp, "/exp"));
    for now in [exp + 1, exp + 86_400, exp + 10 * 365 * 86_400, u64::MAX] {
        assert_eq!(
            verify_at(&bytes, now, false).expect_err("expired").code,
            Code::TimeExp
        );
        let bundle = verify_at(&bytes, now, true).expect("historical mode accepts it");
        assert_eq!(bundle.warnings(), [Code::BundleExpired]);
    }
    assert!(
        verify_at(&bytes, exp - 1, true)
            .expect("not expired")
            .warnings()
            .is_empty()
    );
    assert_eq!(
        verify_at(&bytes, exp, true).expect("expired").warnings(),
        [Code::BundleExpired]
    );
}

#[test]
fn a_bundle_issued_in_the_future_is_rejected_in_both_modes() {
    let bytes = next();
    verify_at(&bytes, CANDIDATE_IAT - DEFAULT_MAX_SKEW, false).expect("within the skew");
    for historical in [false, true] {
        let error = verify_at(&bytes, CANDIDATE_IAT - DEFAULT_MAX_SKEW - 1, historical)
            .expect_err("issued in the future");
        assert_eq!(
            (error.code, error.path.as_str()),
            (Code::TimeIatFuture, "/iat")
        );
    }
}

#[test]
fn the_expiry_of_the_held_bundle_does_not_block_its_successor() {
    let held = held();
    let late = held.exp() + 1;
    let bytes = signed(
        &payload(CURRENT_VERSION + 1, late - 86_400, &Roots::new("a")),
        &Roots::new("a"),
    );
    let accepted = TrustBundle::verify_chain(&bytes, Some(held), late, false)
        .expect("a held bundle that has expired still authenticates by its root keys");
    assert_eq!(accepted.version(), CURRENT_VERSION + 1);
}

fn both<'a>(first: &'a Roots, second: &'a Roots) -> Vec<Sig<'a>> {
    [first, second]
        .into_iter()
        .flat_map(|roots| [Sig::honest(&roots.es256), Sig::honest(&roots.ml_dsa)])
        .collect()
}

#[test]
fn the_root_keys_rotate_through_the_chain() {
    let (a, b, c) = (Roots::new("a"), Roots::new("b"), Roots::new("c"));
    let v18_payload = payload(18, CANDIDATE_IAT, &b);

    let by_old = signed(&v18_payload, &a);
    let by_new = signed(&v18_payload, &b);
    for (name, bytes) in [
        ("only the old roots", &by_old),
        ("only the new roots", &by_new),
    ] {
        let error = verify(bytes).expect_err(name);
        assert_eq!(
            (error.code, error.path.as_str()),
            (Code::KeyUnknown, "/signatures"),
            "{name}"
        );
    }

    let by_both = envelope(&v18_payload, &both(&a, &b));
    let second = verify(&by_both).expect("version 18 is signed by the old and by the new roots");
    assert_eq!(
        second.root_key(&b.es256.kid).map(|key| key.entry.alg),
        Some(Alg::Es256)
    );
    assert!(second.root_key(&a.es256.kid).is_none());

    let half_new = envelope(
        &v18_payload,
        &[
            Sig::honest(&a.es256),
            Sig::honest(&a.ml_dsa),
            Sig::honest(&b.es256),
        ],
    );
    assert_eq!(code(&half_new), Code::SigPolicyUnmet);
    let half_old = envelope(
        &v18_payload,
        &[
            Sig::honest(&a.ml_dsa),
            Sig::honest(&b.es256),
            Sig::honest(&b.ml_dsa),
        ],
    );
    assert_eq!(code(&half_old), Code::SigPolicyUnmet);
    let corrupt = edited_signature_bytes(&by_both, 3, |raw| raw[0] ^= 1);
    assert_eq!(
        rejection(&corrupt),
        (Code::SigInvalid, "/signatures/3".into())
    );
    let swapped = edited_signatures(&by_both, |sigs| sigs.swap(0, 3));
    verify(&swapped).expect("the order of the signatures does not matter");
    let mixed = envelope(
        &v18_payload,
        &[
            Sig::honest(&a.es256),
            Sig::honest(&a.ml_dsa),
            Sig::honest(&c.es256),
            Sig::honest(&c.ml_dsa),
        ],
    );
    assert_eq!(
        rejection(&mixed).0,
        Code::KeyUnknown,
        "signers that belong to neither set"
    );

    let v19_payload = payload(19, CANDIDATE_IAT + 86_400, &c);
    let v19 = envelope(&v19_payload, &both(&b, &c));
    let third = TrustBundle::verify_chain(&v19, Some(&second), NOW, false)
        .expect("signed by the held roots and by its own");
    assert_eq!(third.version(), 19);

    let stale = envelope(&v19_payload, &both(&a, &c));
    let error = TrustBundle::verify_chain(&stale, Some(&second), NOW, false)
        .expect_err("the old roots no longer sign");
    assert_eq!(error.code, Code::KeyUnknown);
    let skipped = TrustBundle::verify_chain(&v19, Some(held()), NOW, false)
        .expect_err("version 19 is not signed by the roots of version 17");
    assert_eq!(skipped.code, Code::KeyUnknown);
}

#[test]
fn a_candidate_that_keeps_the_root_keys_needs_only_their_signatures() {
    let a = Roots::new("a");
    let accepted = verify(&signed(&payload(18, CANDIDATE_IAT, &a), &a)).expect("the same roots");
    assert_eq!(accepted.version(), 18);
}

#[test]
fn a_rotation_bundle_signed_by_both_generations_can_be_a_pin() {
    let (a, b) = (Roots::new("a"), Roots::new("b"));
    let payload = payload(18, CANDIDATE_IAT, &b);
    let bytes = envelope(
        &payload,
        &[
            Sig::honest(&a.es256),
            Sig::honest(&a.ml_dsa),
            Sig::honest(&b.es256),
            Sig::honest(&b.ml_dsa),
        ],
    );
    let anchor =
        TrustBundle::from_anchor(&bytes, &payload_hash(&payload)).expect("signed by its own roots");
    assert_eq!(anchor.version(), 18);
    let only_old = envelope(&payload, &[Sig::honest(&a.es256), Sig::honest(&a.ml_dsa)]);
    let error = TrustBundle::from_anchor(&only_old, &payload_hash(&payload))
        .expect_err("not by its own roots");
    assert_eq!(error.code, Code::KeyUnknown);
}

#[test]
fn an_outsider_cannot_install_root_keys_by_signing_with_them() {
    let outsiders = Roots::new("outsider");
    let a = Roots::new("a");
    for (name, historical) in [("operational", false), ("historical", true)] {
        let payload = payload(CURRENT_VERSION + 1, CANDIDATE_IAT, &outsiders);
        let bytes = signed(&payload, &outsiders);
        let error = verify_at(&bytes, NOW, historical).expect_err(name);
        assert_eq!(
            (error.code, error.path.as_str()),
            (Code::KeyUnknown, "/signatures"),
            "{name}"
        );
    }
    let mut roots = a.keys();
    roots.as_array_mut().expect("an array").extend(
        outsiders
            .keys()
            .as_array()
            .expect("an array")
            .iter()
            .cloned(),
    );
    let payload = with(next_payload(), "/root_keys", roots);
    let bytes = signed(&payload, &outsiders);
    assert_eq!(
        code(&bytes),
        Code::KeyUnknown,
        "listing the old roots too does not help"
    );
    let by_old = signed(&payload, &a);
    verify(&by_old).expect("the held roots may add keys that never sign here");
}

#[test]
fn the_kid_of_every_key_is_its_thumbprint() {
    let roots = Roots::new("a");
    let wrong = b64(&[7; 32]);
    for pointer in [
        "/root_keys/0/kid",
        "/root_keys/1/kid",
        "/issuers/0/keys/0/kid",
        "/issuers/0/keys/1/kid",
        "/logs/0/keys/0/kid",
        "/witnesses/2/keys/0/kid",
        "/attestors/1/kid",
        "/status_list_issuers/0/keys/1/kid",
        "/deciders/0/keys/0/kid",
    ] {
        let payload = with(next_payload(), pointer, wrong.clone().into());
        assert_eq!(
            rejection(&signed(&payload, &roots)),
            (Code::KeyUnknown, pointer.into()),
            "{pointer}"
        );
    }
}

#[test]
fn a_kid_member_inside_the_jwk_must_be_the_thumbprint() {
    let roots = Roots::new("a");
    let mut payload = next_payload();
    payload["issuers"][0]["keys"][0]["jwk"]["kid"] = b64(&[9; 32]).into();
    assert_eq!(
        rejection(&signed(&payload, &roots)),
        (Code::KeyUnknown, "/issuers/0/keys/0/jwk".into())
    );
    let mut payload = next_payload();
    let own = payload["issuers"][0]["keys"][0]["kid"].clone();
    payload["issuers"][0]["keys"][0]["jwk"]["kid"] = own;
    verify(&signed(&payload, &roots)).expect("a jwk kid that is the thumbprint");
}

#[test]
fn the_alg_of_a_key_entry_is_the_alg_of_its_jwk() {
    let roots = Roots::new("a");
    for (pointer, alg) in [
        ("/issuers/0/keys/0/alg", "ML-DSA-65"),
        ("/issuers/0/keys/1/alg", "ES256"),
        ("/witnesses/0/keys/0/alg", "ML-DSA-65"),
        ("/attestors/0/alg", "ML-DSA-65"),
    ] {
        let payload = with(next_payload(), pointer, alg.into());
        let (code, path) = rejection(&signed(&payload, &roots));
        assert_eq!(code, Code::AlgMismatch, "{pointer}");
        assert_eq!(path, pointer, "{pointer}");
    }
}

#[test]
fn a_jwk_that_cannot_be_loaded_rejects_the_bundle() {
    let roots = Roots::new("a");
    let es256 = Signer::es256("issuer/es256");
    let private = {
        let mut jwk = es256.jwk.clone();
        jwk["d"] = b64(&[1; 32]).into();
        jwk
    };
    let off_curve = {
        let mut jwk = es256.jwk.clone();
        jwk["y"] = b64(&[1; 32]).into();
        jwk
    };
    let secp256k1 = {
        let mut jwk = es256.jwk.clone();
        jwk["crv"] = "secp256k1".into();
        jwk
    };
    let ed25519 = json!({"kty": "OKP", "crv": "Ed25519", "alg": "EdDSA", "x": b64(&[3; 32])});
    let no_alg = {
        let mut jwk = es256.jwk.clone();
        jwk.as_object_mut().expect("an object").remove("alg");
        jwk
    };
    let verify_only = {
        let mut jwk = es256.jwk.clone();
        jwk["key_ops"] = json!(["sign"]);
        jwk
    };
    for (name, jwk) in [
        ("private material", private),
        ("a point off the curve", off_curve),
        ("another curve", secp256k1),
        ("an Ed25519 key", ed25519),
        ("no alg", no_alg),
        ("key_ops without verify", verify_only),
    ] {
        let payload = with(next_payload(), "/issuers/0/keys/0/jwk", jwk);
        let (code, path) = rejection(&signed(&payload, &roots));
        assert_eq!(code, Code::KeyUnknown, "{name}");
        assert_eq!(path, "/issuers/0/keys/0/jwk", "{name}");
    }
    let bad_alg = {
        let mut jwk = es256.jwk.clone();
        jwk["alg"] = "ES384".into();
        jwk
    };
    let payload = with(next_payload(), "/issuers/0/keys/0/jwk", bad_alg);
    assert_eq!(code(&signed(&payload, &roots)), Code::AlgMismatch);
}

#[test]
fn a_candidate_that_is_not_a_trust_bundle_is_rejected_before_any_signature_is_checked() {
    let roots = Roots::new("a");
    let payload = next_payload();
    let receipt = Sig {
        typ: "glemo-receipt+jwt".into(),
        ..Sig::honest(&roots.es256)
    };
    assert_eq!(
        code(&envelope(&payload, &[receipt, Sig::honest(&roots.ml_dsa)])),
        Code::Typ
    );
    let es384 = Sig {
        alg: "ES384".into(),
        ..Sig::honest(&roots.es256)
    };
    assert_eq!(
        code(&envelope(&payload, &[es384, Sig::honest(&roots.ml_dsa)])),
        Code::AlgNotAllowed
    );
    let major_two = with(next_payload(), "/profile", "glemo-trust-bundle/2.0".into());
    assert_eq!(code(&signed(&major_two, &roots)), Code::ProfileUnsupported);
    let mut oversized = next();
    oversized.resize(1024 * 1024 + 1, b' ');
    assert_eq!(code(&oversized), Code::Size);
    assert_eq!(code(b"{}"), Code::Parse);
    assert_eq!(code(b""), Code::Parse);
    let noncanonical = {
        let mut value: Value = serde_json::from_slice(&next()).expect("an envelope");
        let pretty = serde_json::to_vec_pretty(&next_payload()).expect("serializable");
        value["payload"] = b64(&pretty).into();
        serde_json::to_vec(&value).expect("serializable")
    };
    assert_eq!(code(&noncanonical), Code::Canon);
}

#[test]
fn the_lookups_resolve_each_role_only_in_its_own_section() {
    let bundle = verify(&next()).expect("a valid chain");
    let issuer = Signer::es256("issuer/es256");
    let issuer_pq = Signer::ml_dsa("issuer/ml-dsa-65");
    let log = Signer::es256("log/es256");
    let witness = Signer::es256("witness/bank-a");
    let attestor = Signer::es256("attestor/k");
    let status = Signer::ml_dsa("status/ml-dsa-65");
    let decider = Signer::es256("decider/bank-a");
    let roots = Roots::new("a");
    let iss = "https://issuer.glemo.io";

    let found = bundle.issuer_key(iss, &issuer.kid).expect("an issuer key");
    assert_eq!(
        (found.entry.kid.as_str(), found.entry.alg.clone()),
        (issuer.kid.as_str(), Extensible::Known(Alg::Es256))
    );
    assert_eq!(found.key().expect("loaded").alg(), Alg::Es256);
    assert_eq!(
        bundle
            .issuer_key(iss, &issuer_pq.kid)
            .expect("a PQ key")
            .key()
            .expect("loaded")
            .alg(),
        Alg::MlDsa65
    );
    assert!(
        bundle
            .issuer_key("https://other.glemo.io", &issuer.kid)
            .is_none()
    );
    assert!(
        bundle
            .issuer_key("https://issuer.glemo.io/", &issuer.kid)
            .is_none()
    );
    assert!(bundle.issuer_key(iss, &b64(&[1; 32])).is_none());
    assert!(bundle.issuer_key(iss, "").is_none());
    for other in [&log, &witness, &attestor, &decider, &roots.es256] {
        assert!(
            bundle.issuer_key(iss, &other.kid).is_none(),
            "{}",
            other.kid
        );
    }

    let found = bundle
        .decider_key("operator-bank-a", &decider.kid)
        .expect("a decider key");
    assert_eq!(found.entry.kid, decider.kid);
    assert!(
        bundle
            .decider_key("operator-bank-b", &decider.kid)
            .is_none()
    );
    assert!(bundle.decider_key("operator-bank-a", &issuer.kid).is_none());
    assert!(bundle.decider_key("", "").is_none());

    assert!(
        bundle
            .log_key("glemo-log-us-east-1-2026", &log.kid)
            .is_some()
    );
    assert!(bundle.log_key("glemo-log-eu", &log.kid).is_none());
    assert!(
        bundle
            .log_key("glemo-log-us-east-1-2026", &issuer.kid)
            .is_none()
    );

    assert!(bundle.witness_key("witness-bank-a", &witness.kid).is_some());
    assert!(
        bundle
            .witness_key("witness-auditor-b", &witness.kid)
            .is_none()
    );

    let found = bundle.attestor_key(&attestor.kid).expect("an attestor");
    assert_eq!(
        (found.entry.role.clone(), found.entry.tee.platform.as_str()),
        (Extensible::Known(AttestorRole::K), "aws-nitro")
    );
    assert!(bundle.attestor_key(&issuer.kid).is_none());

    let found = bundle
        .status_key("https://status.glemo.io/receipts/2026-11/07", &status.kid)
        .expect("a status list key");
    assert_eq!(found.key().expect("loaded").alg(), Alg::MlDsa65);
    assert!(
        bundle
            .status_key("https://issuer.glemo.io/receipts/2026-11/07", &status.kid)
            .is_none(),
        "a list that no entry covers has no key"
    );
    assert!(
        bundle
            .status_key("https://status.glemo.io/receipts", &status.kid)
            .is_none(),
        "the prefix ends in a slash and the uri must start with it"
    );
    assert!(
        bundle
            .status_key("https://status.glemo.io/receipts/2026-11/07", &issuer.kid)
            .is_none()
    );

    let found = bundle.root_key(&roots.ml_dsa.kid).expect("a root key");
    assert_eq!(found.entry.alg, Alg::MlDsa65);
    assert!(bundle.root_key(&issuer.kid).is_none());
}

#[test]
fn a_key_from_the_bundle_verifies_a_signature_by_its_owner() {
    let bundle = verify(&next()).expect("a valid chain");
    let issuer = Signer::es256("issuer/es256");
    let message = b"signing input";
    let signature = issuer.sign(message);
    let found = bundle
        .issuer_key("https://issuer.glemo.io", &issuer.kid)
        .expect("an issuer key");
    assert_eq!(
        Es256.verify(found.key().expect("loaded"), message, &signature),
        Ok(())
    );
    assert!(
        Es256
            .verify(found.key().expect("loaded"), b"another input", &signature)
            .is_err()
    );
    let pq = Signer::ml_dsa("issuer/ml-dsa-65");
    let found = bundle
        .issuer_key("https://issuer.glemo.io", &pq.kid)
        .expect("a PQ key");
    assert_eq!(
        glemo_verify_core::sig::MlDsa65.verify(
            found.key().expect("loaded"),
            message,
            &pq.sign(message)
        ),
        Ok(())
    );
}

#[test]
fn the_release_signing_keys_are_looked_up_by_version() {
    let roots = Roots::new("a");
    let release = Signer::es256("release/es256");
    let mut payload = next_payload();
    payload["verifier_releases"][0]["keys"] =
        json!([release.entry(CANDIDATE_IAT - 86_400, CANDIDATE_IAT + 86_400)]);
    let bundle = verify(&signed(&payload, &roots)).expect("a valid chain");
    assert!(bundle.release_key("0.1.0", &release.kid).is_some());
    assert!(bundle.release_key("0.2.0", &release.kid).is_none());
    assert!(bundle.release_key("0.1.0", &b64(&[5; 32])).is_none());
    assert_eq!(
        bundle.claims().verifier_releases[0].artifact_hashes.len(),
        2
    );
}

#[test]
fn a_single_changed_byte_never_yields_a_bundle() {
    let bytes = next();
    let step = bytes.len().div_ceil(97);
    let mut index = 0;
    while index < bytes.len() {
        for flip in [0x01, 0x20] {
            let mut mutated = bytes.clone();
            mutated[index] ^= flip;
            assert!(
                verify(&mutated).is_err(),
                "byte {index} xor {flip:#x} was accepted"
            );
        }
        index += step;
    }
}

/// The public key of the Ed25519 secret key made of 32 bytes `n`, for the `n` the tests use.
fn eddsa_x(n: u8) -> [u8; 32] {
    let text = match n {
        7 => "ea4a6c63e29c520abef5507b132ec5f9954776aebebe7b92421eea691446d22c",
        8 => "1398f62c6d1a457c51ba6a4b5f3dbd2f69fca93216218dc8997e416bd17d93ca",
        9 => "fd1724385aa0c75b64fb78cd602fa1d991fdebf76b13c58ed702eac835e9f618",
        42 => "197f6b23e16c8532c6abc838facd5ea789be0c76b2920334039bfa8b3d368d61",
        43 => "4508a07aa941707f3eb2db94c8897a80b2c1197476b6de213ac273df7d86c4ff",
        44 => "9475c6cf0eda34057528d8694781ecc92ad639d7e2bd27761ed3ef74924beb07",
        45 => "a87b8a99bd88a69686c994a80b629d8154871aa295540834c01d79f4f916502f",
        _ => panic!("no Ed25519 key for {n}"),
    };
    common::hex(text).try_into().expect("32 bytes")
}

/// The RFC 7638 thumbprint of an Ed25519 key (RFC 8037 section 2).
fn eddsa_thumbprint(x: &[u8; 32]) -> String {
    let canonical = format!(r#"{{"crv":"Ed25519","kty":"OKP","x":"{}"}}"#, b64(x));
    b64(&Sha256::digest(canonical.as_bytes()))
}

fn eddsa_kid(n: u8) -> String {
    eddsa_thumbprint(&eddsa_x(n))
}

fn eddsa_entry(n: u8) -> Value {
    json!({
        "kid": eddsa_kid(n),
        "alg": "EdDSA",
        "jwk": {"kty": "OKP", "crv": "Ed25519", "alg": "EdDSA", "x": b64(&eddsa_x(n))},
        "nbf": CANDIDATE_IAT - 86_400,
        "exp": CANDIDATE_IAT + 365 * 86_400,
        "revoked_at": null,
        "key_leaf_hash": b64(&[n; 32])
    })
}

#[test]
fn a_key_of_an_algorithm_this_verifier_does_not_implement_does_not_reject_the_bundle() {
    let roots = Roots::new("a");
    let mut payload = next_payload();
    payload["issuers"][0]["keys"]
        .as_array_mut()
        .expect("an array")
        .push(eddsa_entry(42));
    payload["issuers"]
        .as_array_mut()
        .expect("an array")
        .push(json!({
            "iss": "https://tenant.glemo.io",
            "keys": [eddsa_entry(43)]
        }));
    payload["deciders"][0]["keys"]
        .as_array_mut()
        .expect("an array")
        .push(eddsa_entry(44));
    let mut attestor = eddsa_entry(45);
    attestor["role"] = "K".into();
    attestor["operator"] = "tenant".into();
    attestor["tee"] = json!({"platform": "none"});
    payload["attestors"]
        .as_array_mut()
        .expect("an array")
        .push(attestor);
    let bundle = verify(&signed(&payload, &roots)).expect("the bundle is accepted");
    assert_eq!(bundle.version(), CURRENT_VERSION + 1);

    for (found, kid) in [
        (
            bundle.issuer_key("https://issuer.glemo.io", &eddsa_kid(42)),
            42,
        ),
        (
            bundle.issuer_key("https://tenant.glemo.io", &eddsa_kid(43)),
            43,
        ),
        (bundle.decider_key("operator-bank-a", &eddsa_kid(44)), 44),
    ] {
        let found = found.unwrap_or_else(|| panic!("the entry {kid} is kept"));
        assert_eq!(found.entry.alg, Extensible::Known(Alg::EdDsa));
        let error = found.key().expect_err("no key is loaded");
        assert_eq!(error, SigError::KeyUnsupported);
        assert_eq!(error.code(), Code::KeyUnknown);
    }
    let attestor = bundle
        .attestor_key(&eddsa_kid(45))
        .expect("the attestor is kept");
    assert_eq!(
        attestor.key().expect_err("no key is loaded").code(),
        Code::KeyUnknown
    );

    let issuer = Signer::es256("issuer/es256");
    let found = bundle
        .issuer_key("https://issuer.glemo.io", &issuer.kid)
        .expect("an ES256 key");
    assert_eq!(found.key().expect("loaded").alg(), Alg::Es256);
    assert!(
        bundle
            .issuer_key("https://tenant.glemo.io", &issuer.kid)
            .is_none()
    );
}

#[test]
fn a_key_that_is_listed_with_an_implemented_algorithm_must_still_be_valid() {
    let roots = Roots::new("a");
    let mut entry = eddsa_entry(42);
    entry["alg"] = "ES256".into();
    let payload = with(next_payload(), "/issuers/0/keys/0", entry);
    assert_eq!(code(&signed(&payload, &roots)), Code::KeyUnknown);
}

#[test]
fn a_later_minor_may_list_algorithms_and_roles_this_verifier_does_not_know() {
    let roots = Roots::new("a");
    let mut payload = with(next_payload(), "/profile", "glemo-trust-bundle/1.1".into());
    let mut entry = eddsa_entry(42);
    entry["alg"] = "ML-DSA-87".into();
    entry["jwk"] = json!({"kty": "AKP", "alg": "ML-DSA-87", "pub": b64(&[1; 8])});
    payload["issuers"][0]["keys"]
        .as_array_mut()
        .expect("an array")
        .push(entry);
    payload["attestors"][0]["role"] = "enclave-proxy".into();
    payload["quorum"] = json!({"of": 3});
    let bundle = verify(&signed(&payload, &roots)).expect("a bundle of a later minor");
    let found = bundle
        .issuer_key("https://issuer.glemo.io", &eddsa_kid(42))
        .expect("the entry is kept");
    assert_eq!(found.entry.alg, Extensible::Other("ML-DSA-87".into()));
    assert_eq!(
        found.key().expect_err("no key is loaded").code(),
        Code::KeyUnknown
    );
    let kid = Signer::es256("attestor/k").kid;
    let attestor = bundle.attestor_key(&kid).expect("the attestor is kept");
    assert_eq!(
        attestor.entry.role,
        Extensible::Other("enclave-proxy".into())
    );
    assert_eq!(attestor.key().expect("loaded").alg(), Alg::Es256);
    assert_eq!(bundle.claims().unknown.len(), 1);
    assert!(bundle.claims().unknown.contains_key("quorum"));

    let major_two = with(next_payload(), "/profile", "glemo-trust-bundle/2.0".into());
    assert_eq!(code(&signed(&major_two, &roots)), Code::ProfileUnsupported);
}

#[test]
fn a_root_key_must_still_be_es256_or_ml_dsa_65() {
    let roots = Roots::new("a");
    for profile in ["glemo-trust-bundle/1.0", "glemo-trust-bundle/1.2"] {
        let mut payload = with(next_payload(), "/profile", profile.into());
        payload["root_keys"]
            .as_array_mut()
            .expect("an array")
            .push(eddsa_entry(42));
        assert_eq!(
            code(&signed(&payload, &roots)),
            Code::AlgNotAllowed,
            "{profile}"
        );
    }
}

#[test]
fn a_kid_is_unique_in_the_whole_bundle() {
    let roots = Roots::new("a");
    let witness = Signer::es256("witness/bank-a");
    let twin = witness.entry(CANDIDATE_IAT - 86_400, CANDIDATE_IAT + 86_400);
    let payload = with(next_payload(), "/witnesses/1/keys/0", twin);
    assert_eq!(
        rejection(&signed(&payload, &roots)),
        (Code::Schema, "/witnesses/1/keys/0/kid".into())
    );
}

#[test]
fn deciders_are_optional() {
    let roots = Roots::new("a");
    let mut payload = next_payload();
    payload
        .as_object_mut()
        .expect("an object")
        .remove("deciders");
    let bundle = verify(&signed(&payload, &roots)).expect("a bundle without deciders");
    let decider = Signer::es256("decider/bank-a");
    assert!(
        bundle
            .decider_key("operator-bank-a", &decider.kid)
            .is_none()
    );
    assert!(bundle.claims().deciders.is_empty());
}

/// The root keys of the matrix: indexes 0 to 2 are ES256, 3 to 5 are ML-DSA-65.
fn matrix_signers() -> Vec<Signer> {
    (1..=3)
        .map(|n| Signer::es256(&format!("matrix/es/{n}")))
        .chain((1..=3).map(|n| Signer::ml_dsa(&format!("matrix/ml/{n}"))))
        .collect()
}

fn root_keys_of(signers: &[Signer], set: &[usize]) -> Value {
    Value::Array(set.iter().map(|index| signers[*index].root()).collect())
}

/// Whether a signer set covers a root set: some ES256 and some ML-DSA-65 key of the set signed.
fn covers(set: &[usize], signed_by: &[usize]) -> bool {
    let by_set = |range: core::ops::Range<usize>| {
        signed_by
            .iter()
            .any(|index| set.contains(index) && range.contains(index))
    };
    by_set(0..3) && by_set(3..6)
}

/// The rule of profile section 3.3.2 and TUF 5.3.4, written without reference to the implementation.
fn expected_outcome(held: &[usize], candidate: &[usize], signed_by: &[usize]) -> Option<Code> {
    if signed_by
        .iter()
        .any(|index| !held.contains(index) && !candidate.contains(index))
    {
        return Some(Code::KeyUnknown);
    }
    let mut sets = vec![held];
    if held != candidate {
        sets.push(candidate);
    }
    for set in sets {
        if !signed_by.iter().any(|index| set.contains(index)) {
            return Some(Code::KeyUnknown);
        }
        if !covers(set, signed_by) {
            return Some(Code::SigPolicyUnmet);
        }
    }
    None
}

#[test]
fn a_rotation_is_accepted_for_every_signer_set_that_covers_both_root_sets() {
    let signers = matrix_signers();
    let pairs: [(&[usize], &[usize], &str); 6] = [
        (&[0, 3], &[0, 3, 1, 4], "the candidate adds keys"),
        (&[0, 3, 1, 4], &[0, 3], "the candidate drops keys"),
        (&[0, 3, 1], &[1, 4, 3], "the sets overlap in part"),
        (&[0, 3], &[1, 4], "the sets are disjoint"),
        (
            &[0, 1, 3],
            &[0, 1, 3],
            "the sets are the same, with two ES256 keys",
        ),
        (&[0, 3, 4], &[0, 2, 5], "the sets share one key"),
    ];
    for (held_set, candidate_set, name) in pairs {
        let held_roots = root_keys_of(&signers, held_set);
        let held_payload = with(
            payload(CURRENT_VERSION, CURRENT_IAT, &Roots::new("a")),
            "/root_keys",
            held_roots,
        );
        let first_es = held_set
            .iter()
            .copied()
            .find(|index| *index < 3)
            .expect("ES256");
        let first_ml = held_set
            .iter()
            .copied()
            .find(|index| *index >= 3)
            .expect("ML-DSA-65");
        let held_bytes = envelope(
            &held_payload,
            &[
                Sig::honest(&signers[first_es]),
                Sig::honest(&signers[first_ml]),
            ],
        );
        let held = TrustBundle::from_anchor(&held_bytes, &payload_hash(&held_payload))
            .expect("the held bundle");

        let payload = with(
            payload(CURRENT_VERSION + 1, CANDIDATE_IAT, &Roots::new("a")),
            "/root_keys",
            root_keys_of(&signers, candidate_set),
        );
        let payload_b64 = b64(&canonical(&payload));
        let signed_entries: Vec<Value> = signers
            .iter()
            .map(|signer| {
                let protected = b64(&canonical(
                    &json!({"alg": signer.alg, "kid": signer.kid, "typ": TYP}),
                ));
                let signature = signer.sign(format!("{protected}.{payload_b64}").as_bytes());
                json!({"protected": protected, "signature": b64(&signature)})
            })
            .collect();

        for mask in 1u32..64 {
            let signed_by: Vec<usize> = (0..6).filter(|index| mask & (1 << index) != 0).collect();
            let entries: Vec<Value> = signed_by
                .iter()
                .map(|index| signed_entries[*index].clone())
                .collect();
            let bytes = serde_json::to_vec(&json!({"payload": payload_b64, "signatures": entries}))
                .expect("serializable");
            let result = TrustBundle::verify_chain(&bytes, Some(&held), NOW, false);
            let expected = expected_outcome(held_set, candidate_set, &signed_by);
            assert_eq!(
                result.as_ref().err().map(|error| error.code),
                expected,
                "{name}: held {held_set:?}, candidate {candidate_set:?}, signed by {signed_by:?}"
            );
        }
    }
}

#[test]
fn every_signature_entry_is_by_a_distinct_key_and_counts_once() {
    let signers = matrix_signers();
    let roots = root_keys_of(&signers, &[0, 1, 3, 4]);
    let held_payload = with(
        payload(CURRENT_VERSION, CURRENT_IAT, &Roots::new("a")),
        "/root_keys",
        roots.clone(),
    );
    let held_bytes = envelope(
        &held_payload,
        &[Sig::honest(&signers[0]), Sig::honest(&signers[3])],
    );
    let held = TrustBundle::from_anchor(&held_bytes, &payload_hash(&held_payload)).expect("held");
    let payload = with(
        payload(CURRENT_VERSION + 1, CANDIDATE_IAT, &Roots::new("a")),
        "/root_keys",
        roots,
    );

    let honest = envelope(
        &payload,
        &[
            Sig::honest(&signers[0]),
            Sig::honest(&signers[3]),
            Sig::honest(&signers[1]),
        ],
    );
    TrustBundle::verify_chain(&honest, Some(&held), NOW, false)
        .expect("an extra valid signature by a root key");

    let repeated = envelope(
        &payload,
        &[
            Sig::honest(&signers[0]),
            Sig::honest(&signers[3]),
            Sig::honest(&signers[0]),
        ],
    );
    let error =
        TrustBundle::verify_chain(&repeated, Some(&held), NOW, false).expect_err("one key twice");
    assert_eq!(
        (error.code, error.path.as_str()),
        (Code::SigPolicyUnmet, "/signatures/2")
    );

    let invalid = edited_signature_bytes(&honest, 2, |raw| raw[0] ^= 1);
    let error = TrustBundle::verify_chain(&invalid, Some(&held), NOW, false)
        .expect_err("an extra signature is checked too");
    assert_eq!(
        (error.code, error.path.as_str()),
        (Code::SigInvalid, "/signatures/2")
    );

    let wrong_alg = Sig {
        alg: "ML-DSA-65".into(),
        ..Sig::honest(&signers[1])
    };
    let error = TrustBundle::verify_chain(
        &envelope(
            &payload,
            &[
                Sig::honest(&signers[0]),
                Sig::honest(&signers[3]),
                wrong_alg,
            ],
        ),
        Some(&held),
        NOW,
        false,
    )
    .expect_err("an ES256 key under an ML-DSA-65 header");
    assert_eq!(error.code, Code::AlgMismatch);

    let only_es = envelope(
        &payload,
        &[Sig::honest(&signers[0]), Sig::honest(&signers[1])],
    );
    assert_eq!(
        TrustBundle::verify_chain(&only_es, Some(&held), NOW, false)
            .expect_err("two ES256")
            .code,
        Code::SigPolicyUnmet,
        "two ES256 signatures never stand for the ML-DSA-65 one"
    );
}

#[test]
fn the_key_that_signs_checkpoints_may_also_sign_status_lists() {
    let roots = Roots::new("a");
    let mut payload = next_payload();
    let log_key = payload["logs"][0]["keys"][0].clone();
    payload["status_list_issuers"][0]["keys"]
        .as_array_mut()
        .expect("an array")
        .push(log_key.clone());
    let bundle = verify(&signed(&payload, &roots)).expect("the log key as a status list key");
    let kid = log_key["kid"].as_str().expect("a kid");
    let as_log = bundle
        .log_key("glemo-log-us-east-1-2026", kid)
        .expect("a log key");
    let as_status = bundle
        .status_key("https://status.glemo.io/receipts/2026-11/07", kid)
        .expect("a status key");
    assert_eq!(as_log.key().expect("loaded").alg(), Alg::Es256);
    assert_eq!(as_status.key().expect("loaded").alg(), Alg::Es256);

    let mut witness = next_payload();
    witness["witnesses"][0]["keys"][0] = log_key;
    assert_eq!(rejection(&signed(&witness, &roots)).0, Code::Schema);
}

fn ed25519(n: u8, edit: impl FnOnce(&mut Value, &mut Value)) -> Value {
    let mut entry = eddsa_entry(n);
    let mut jwk = entry["jwk"].take();
    let mut kid = entry["kid"].take();
    edit(&mut jwk, &mut kid);
    entry["jwk"] = jwk;
    entry["kid"] = kid;
    entry
}

#[test]
fn an_ed25519_entry_is_validated_even_though_no_backend_loads_it() {
    let roots = Roots::new("a");
    let place = |entry: Value| {
        let payload = with(next_payload(), "/issuers/0/keys/0", entry);
        rejection(&signed(&payload, &roots))
    };
    verify(&signed(
        &with(next_payload(), "/issuers/0/keys/0", eddsa_entry(7)),
        &roots,
    ))
    .expect("a well-formed Ed25519 entry");
    let mut declared = eddsa_entry(7);
    declared["jwk"]["use"] = "sig".into();
    declared["jwk"]["key_ops"] = json!(["verify"]);
    declared["jwk"]["kid"] = eddsa_kid(7).into();
    verify(&signed(
        &with(next_payload(), "/issuers/0/keys/0", declared),
        &roots,
    ))
    .expect("an entry that declares use, key_ops and its own kid");

    let cases: Vec<(&str, Value, Code, &str)> = vec![
        (
            "a kid that is not the thumbprint",
            ed25519(7, |_, kid| *kid = eddsa_kid(8).into()),
            Code::KeyUnknown,
            "/issuers/0/keys/0/kid",
        ),
        (
            "a thumbprint over another key",
            ed25519(7, |jwk, _| jwk["x"] = b64(&eddsa_x(9)).into()),
            Code::KeyUnknown,
            "/issuers/0/keys/0/kid",
        ),
        (
            "kty EC",
            ed25519(7, |jwk, _| jwk["kty"] = "EC".into()),
            Code::KeyUnknown,
            "/issuers/0/keys/0/jwk",
        ),
        (
            "crv X25519",
            ed25519(7, |jwk, _| jwk["crv"] = "X25519".into()),
            Code::KeyUnknown,
            "/issuers/0/keys/0/jwk",
        ),
        (
            "an x of 31 bytes",
            ed25519(7, |jwk, _| jwk["x"] = b64(&eddsa_x(7)[..31]).into()),
            Code::KeyUnknown,
            "/issuers/0/keys/0/jwk",
        ),
        (
            "an x with padding",
            ed25519(7, |jwk, _| {
                jwk["x"] = format!("{}=", b64(&eddsa_x(7))).into();
            }),
            Code::KeyUnknown,
            "/issuers/0/keys/0/jwk",
        ),
        (
            "a missing x",
            ed25519(7, |jwk, _| {
                jwk.as_object_mut().expect("an object").remove("x");
            }),
            Code::KeyUnknown,
            "/issuers/0/keys/0/jwk",
        ),
        (
            "the private member d",
            ed25519(7, |jwk, _| jwk["d"] = b64(&[1; 32]).into()),
            Code::KeyUnknown,
            "/issuers/0/keys/0/jwk",
        ),
        (
            "a use other than sig",
            ed25519(7, |jwk, _| jwk["use"] = "enc".into()),
            Code::KeyUnknown,
            "/issuers/0/keys/0/jwk",
        ),
        (
            "key_ops without verify",
            ed25519(7, |jwk, _| jwk["key_ops"] = json!(["sign"])),
            Code::KeyUnknown,
            "/issuers/0/keys/0/jwk",
        ),
        (
            "key_ops that repeat a value",
            ed25519(7, |jwk, _| jwk["key_ops"] = json!(["verify", "verify"])),
            Code::KeyUnknown,
            "/issuers/0/keys/0/jwk",
        ),
        (
            "a use that is not a string",
            ed25519(7, |jwk, _| jwk["use"] = 1.into()),
            Code::KeyUnknown,
            "/issuers/0/keys/0/jwk",
        ),
        (
            "a jwk kid member that is not the thumbprint",
            ed25519(7, |jwk, _| jwk["kid"] = eddsa_kid(8).into()),
            Code::KeyUnknown,
            "/issuers/0/keys/0/jwk",
        ),
        (
            "a jwk kid member that is not a string",
            ed25519(7, |jwk, _| jwk["kid"] = 1.into()),
            Code::KeyUnknown,
            "/issuers/0/keys/0/jwk",
        ),
        (
            "an x that is not a point of the curve",
            ed25519(7, |jwk, kid| {
                let mut x = [0u8; 32];
                x[0] = 2;
                jwk["x"] = b64(&x).into();
                *kid = eddsa_thumbprint(&x).into();
            }),
            Code::KeyUnknown,
            "/issuers/0/keys/0/jwk",
        ),
        (
            "an x that is the identity with the sign bit",
            ed25519(7, |jwk, kid| {
                let mut x = [0u8; 32];
                x[0] = 1;
                x[31] = 0x80;
                jwk["x"] = b64(&x).into();
                *kid = eddsa_thumbprint(&x).into();
            }),
            Code::KeyUnknown,
            "/issuers/0/keys/0/jwk",
        ),
        (
            "an x that is the identity, a point of order 1",
            ed25519(7, |jwk, kid| {
                let mut x = [0u8; 32];
                x[0] = 1;
                jwk["x"] = b64(&x).into();
                *kid = eddsa_thumbprint(&x).into();
            }),
            Code::KeyUnknown,
            "/issuers/0/keys/0/jwk",
        ),
        (
            "an x that is a point of order 8",
            ed25519(7, |jwk, kid| {
                let x =
                    common::hex("c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac037a");
                jwk["x"] = b64(&x).into();
                *kid = eddsa_thumbprint(&x.try_into().expect("32 bytes")).into();
            }),
            Code::KeyUnknown,
            "/issuers/0/keys/0/jwk",
        ),
        (
            "an x whose y is not below the field prime",
            ed25519(7, |jwk, kid| {
                let x = [0xff; 32];
                jwk["x"] = b64(&x).into();
                *kid = eddsa_thumbprint(&x).into();
            }),
            Code::KeyUnknown,
            "/issuers/0/keys/0/jwk",
        ),
        (
            "a jwk alg other than EdDSA",
            ed25519(7, |jwk, _| jwk["alg"] = "ES256".into()),
            Code::AlgMismatch,
            "/issuers/0/keys/0/alg",
        ),
        (
            "no jwk alg",
            ed25519(7, |jwk, _| {
                jwk.as_object_mut().expect("an object").remove("alg");
            }),
            Code::KeyUnknown,
            "/issuers/0/keys/0/jwk",
        ),
    ];
    for (name, entry, code, path) in cases {
        assert_eq!(place(entry), (code, path.into()), "{name}");
    }
    for (pointer, name) in [
        ("/deciders/0/keys/0", "a decider key"),
        ("/attestors/0", "an attestor key"),
    ] {
        let mut entry = ed25519(7, |_, kid| *kid = eddsa_kid(8).into());
        if pointer == "/attestors/0" {
            entry["role"] = "K".into();
            entry["operator"] = "tenant".into();
            entry["tee"] = json!({"platform": "none"});
        }
        let payload = with(next_payload(), pointer, entry);
        assert_eq!(
            rejection(&signed(&payload, &roots)).0,
            Code::KeyUnknown,
            "{name}"
        );
    }
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(256))]

    #[test]
    fn no_input_makes_the_chain_verification_panic(
        bytes in proptest::collection::vec(any::<u8>(), 0..4096),
        now in any::<u64>(),
        historical in any::<bool>(),
    ) {
        let held = held();
        let _ = TrustBundle::verify_chain(&bytes, Some(held), now, historical);
        let _ = TrustBundle::verify_chain(&bytes, None, now, historical);
        let _ = TrustBundle::from_anchor(&bytes, &[0; 32]);
        let _ = held.check_clock(now, historical);
    }
}
