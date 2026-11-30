//! Receipts that are not vectors of the profile's list: each is valid except for one thing and exercises a branch
//! of the verifier that the vectors do not reach.

use crate::fixtures::{IAT, Keys, Spec, authorization_receipt, decision_receipt, mandate};
use crate::keys::{Signer, b64};
use crate::manifest::Expectation;
use crate::receipt::{Bytes, DecisionSignature, Receipt, SigPlan, hash_b64, opaque};
use crate::tv_r::*;
use glemo_formats::Code;
use glemo_verify_core::{CheckStatus, Result3};
use glemo_verify_core::{Inputs, Report, VerifyOptions, verify_receipt};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};

fn on(cx: &Ctx<'_>, receipt: Receipt<'_>) -> Vector {
    cx.vector(
        "V-000",
        "variant",
        "3.2",
        "",
        receipt.seal(),
        Expectation::valid(),
    )
}

fn failure(report: &Report) -> Option<(&str, Code)> {
    report
        .checks
        .iter()
        .find(|check| check.status == CheckStatus::Fail)
        .and_then(|check| Some((check.id.as_str(), check.code?)))
}

fn warnings(report: &Report) -> Vec<(&str, Code)> {
    report
        .checks
        .iter()
        .filter(|check| check.status == CheckStatus::Warn)
        .filter_map(|check| Some((check.id.as_str(), check.code?)))
        .collect()
}

fn cosigner(keys: &Keys, required: bool) -> Value {
    json!([{"alg": "ES256", "kid": keys.cosigner.kid, "role": "bank", "required": required}])
}

#[test]
fn a_receipt_bound_to_a_holder_key_needs_a_key_binding_unless_the_verifier_is_the_audience() {
    let keys = Keys::new();
    let cx = Ctx {
        keys: &keys,
        base: bundle(&keys),
    };
    let mut r = cx.decision(101);
    set(&mut r.claims, "/cnf", json!({"jkt": opaque("holder key")}));
    let vector = on(&cx, r);

    let report = verify(&vector, |_| {});
    assert_eq!(failure(&report), Some(("key_binding", Code::KbRequired)));
    assert_eq!(report.result, Result3::Invalid);

    let report = verify_with(&vector, |options| options.i_am_audience = true);
    assert_eq!(report.result, Result3::Valid, "{:?}", report.checks);

    let report = verify(&vector, |inputs| inputs.kb_jwt = Some("a.b.c"));
    assert_eq!(report.result, Result3::Invalid);
    assert_eq!(failure(&report), Some(("key_binding", Code::KbJwt)));
}

fn verify_with(vector: &Vector, edit: impl FnOnce(&mut VerifyOptions)) -> Report {
    let bundle = trust_bundle(vector);
    let mut options = vector.options.verify_options();
    edit(&mut options);
    verify_receipt(&vector.receipt, &Inputs::new(&bundle), &options)
}

#[test]
fn an_nbf_in_the_future_beyond_the_skew_is_fatal() {
    let keys = Keys::new();
    let cx = Ctx {
        keys: &keys,
        base: bundle(&keys),
    };
    let mut r = cx.decision(102);
    set(&mut r.claims, "/nbf", IAT + 250);
    let mut vector = on(&cx, r);
    vector.options = Options::at(IAT - 100);
    let report = verify(&vector, |_| {});
    assert_eq!(failure(&report), Some(("time", Code::TimeNbf)));
    vector.options = Options::at(IAT - 40);
    assert_eq!(verify(&vector, |_| {}).result, Result3::Valid);
}

#[test]
fn a_required_cosigner_whose_signature_is_invalid_is_fatal() {
    let keys = Keys::new();
    let cx = Ctx {
        keys: &keys,
        base: bundle(&keys),
    };
    let mut r = cx.decision(103);
    set(
        &mut r.claims,
        "/sig_policy/cosigners",
        cosigner(&keys, true),
    );
    r.signatures
        .push(SigPlan::new(&keys.cosigner).with_bytes(Bytes::OverAnotherMessage));
    let report = verify(&on(&cx, r), |_| {});
    assert_eq!(failure(&report), Some(("signature.2", Code::SigInvalid)));

    let mut r = cx.decision(104);
    set(
        &mut r.claims,
        "/sig_policy/cosigners",
        cosigner(&keys, true),
    );
    r.signatures.push(SigPlan::new(&keys.cosigner));
    let report = verify(&on(&cx, r), |_| {});
    assert_eq!(report.result, Result3::Valid, "{:?}", report.checks);
    assert!(warnings(&report).is_empty());
}

#[test]
fn an_optional_cosigner_that_did_not_sign_is_a_warning() {
    let keys = Keys::new();
    let cx = Ctx {
        keys: &keys,
        base: bundle(&keys),
    };
    let mut r = cx.decision(105);
    set(
        &mut r.claims,
        "/sig_policy/cosigners",
        cosigner(&keys, false),
    );
    let report = verify(&on(&cx, r), |_| {});
    assert_eq!(report.result, Result3::Valid);
    assert_eq!(warnings(&report), [("sig_policy", Code::CosignerMissing)]);
}

#[test]
fn a_cosigner_key_the_bundle_does_not_list_fails_only_when_the_cosigner_is_required() {
    let keys = Keys::new();
    let cx = Ctx {
        keys: &keys,
        base: bundle(&keys),
    };
    let without_cosigner = bundle_with(&keys, BUNDLE_IAT, |p| {
        p.as_object_mut().expect("an object").remove("cosigners");
    });
    for (required, n) in [(false, 106), (true, 107)] {
        let mut r = cx.decision(n);
        set(
            &mut r.claims,
            "/sig_policy/cosigners",
            cosigner(&keys, required),
        );
        r.signatures.push(SigPlan::new(&keys.cosigner));
        let vector = on(&cx, r).with_bundle(without_cosigner.clone());
        let report = verify(&vector, |_| {});
        if required {
            assert_eq!(failure(&report), Some(("keys", Code::KeyUnknown)));
        } else {
            assert_eq!(report.result, Result3::Valid);
            assert_eq!(warnings(&report), [("signature.2", Code::CosignerInvalid)]);
        }
    }
}

#[test]
fn a_declared_post_quantum_decision_signature_must_be_present() {
    let keys = Keys::new();
    let cx = Ctx {
        keys: &keys,
        base: bundle(&keys),
    };
    let mut r = cx.decision(108);
    set(
        &mut r.claims,
        "/sig_policy/decision_signer/pq_alg",
        "ML-DSA-65",
    );
    let report = verify(&on(&cx, r), |_| {});
    assert_eq!(
        failure(&report),
        Some(("decision_signer", Code::DecisionSigInvalid))
    );
}

#[test]
fn the_signature_policy_demands_a_post_quantum_algorithm_from_min_pq_from() {
    let keys = Keys::new();
    let cx = Ctx {
        keys: &keys,
        base: bundle(&keys),
    };
    for (min_pq_from, post_quantum) in [("2026-11-01", true), ("2999-01-01", false)] {
        let mut r = cx.decision(109);
        set(&mut r.claims, "/sig_policy/required_algs", json!(["ES256"]));
        set(&mut r.claims, "/sig_policy/min_pq_from", min_pq_from);
        let signers = r.claims["sig_policy"]["signers"][0].clone();
        set(&mut r.claims, "/sig_policy/signers", json!([signers]));
        r.signatures.truncate(1);
        let report = verify(&on(&cx, r), |_| {});
        assert_eq!(failure(&report), Some(("sig_policy", Code::SigPolicyUnmet)));
        let detail = &report.checks.last().expect("a check").detail;
        assert_eq!(detail.contains("post-quantum"), post_quantum, "{detail}");
    }
}

#[test]
fn an_issuer_verdict_needs_the_decision_in_the_issuer_scope() {
    let keys = Keys::new();
    let cx = Ctx {
        keys: &keys,
        base: bundle(&keys),
    };
    let mut r = decision_receipt(&keys, &spec(110, |s| s.mode = "issuer_verdict"));
    let scope = r.claims["sig_policy"]["issuer_scope"]
        .as_array()
        .expect("an array")
        .clone();
    let without: Vec<Value> = scope.into_iter().filter(|c| c != "decision").collect();
    set(
        &mut r.claims,
        "/sig_policy/issuer_scope",
        Value::Array(without),
    );
    let report = verify(&on(&cx, r), |_| {});
    assert_eq!(
        failure(&report),
        Some(("decision_signer", Code::IssuerScope))
    );
}

#[test]
fn the_key_of_the_decision_is_held_to_its_validity_and_revocation_at_iat() {
    let keys = Keys::new();
    let cx = Ctx {
        keys: &keys,
        base: bundle(&keys),
    };
    let cases = [
        (
            "exp",
            json!(IAT - 86_400),
            Some(Code::DecisionKeyNotValidAtIat),
            IAT + 3_600,
        ),
        (
            "revoked_at",
            json!(IAT - 3_600),
            Some(Code::KeyRevoked),
            IAT + 3_600,
        ),
        ("revoked_at", json!(IAT + 86_400), None, IAT + 90_100),
    ];
    for (member, value, code, bundle_iat) in cases {
        let held = bundle_with(&keys, bundle_iat - 100, |p| {
            set(p, &format!("/deciders/0/keys/0/{member}"), value.clone());
        });
        let mut vector = on(&cx, cx.decision(111)).with_bundle(held);
        vector.options = Options::at(bundle_iat);
        let report = verify(&vector, |_| {});
        match code {
            Some(code) => assert_eq!(failure(&report), Some(("decision_signer", code))),
            None => {
                assert_eq!(report.result, Result3::Valid, "{:?}", report.checks);
                assert_eq!(
                    warnings(&report),
                    [("decision_signer", Code::KeyRevokedAfterIat)]
                );
            }
        }
    }
}

fn cosigner_bundle(keys: &Keys, role: &str, tweak: impl FnOnce(&mut Value)) -> Bundle {
    bundle_with(keys, BUNDLE_IAT, |p| {
        p["deciders"][0]["keys"]
            .as_array_mut()
            .expect("an array")
            .retain(|entry| entry["kid"] != keys.cosigner.kid.as_str());
        let mut entry = keys.cosigner.entry(KEY_NBF, KEY_EXP);
        tweak(&mut entry);
        set(
            p,
            "/cosigners",
            json!([{"id": "cosigner-bank-a", "role": role, "keys": [entry]}]),
        );
    })
}

fn cosigned<'k>(cx: &Ctx<'k>, n: u64, role: &str) -> Receipt<'k> {
    let keys: &'k Keys = cx.keys;
    let mut r = decision_receipt(keys, &Spec::new(n));
    set(
        &mut r.claims,
        "/sig_policy/cosigners",
        json!([{"alg": "ES256", "kid": keys.cosigner.kid, "role": role, "required": true}]),
    );
    r.signatures.push(SigPlan::new(&keys.cosigner));
    r
}

#[test]
fn a_cosigner_key_resolves_in_the_cosigner_registry_under_its_role() {
    let keys = Keys::new();
    let cx = Ctx {
        keys: &keys,
        base: bundle(&keys),
    };
    let vector =
        on(&cx, cosigned(&cx, 120, "bank")).with_bundle(cosigner_bundle(&keys, "bank", |_| {}));
    let report = verify(&vector, |_| {});
    assert_eq!(report.result, Result3::Valid, "{:?}", report.checks);
    assert!(warnings(&report).is_empty());

    let vector =
        on(&cx, cosigned(&cx, 121, "bank")).with_bundle(cosigner_bundle(&keys, "auditor", |_| {}));
    let report = verify(&vector, |_| {});
    assert_eq!(failure(&report), Some(("keys", Code::KeyUnknown)));
}

#[test]
fn a_decider_key_never_satisfies_a_cosigner() {
    let keys = Keys::new();
    let cx = Ctx {
        keys: &keys,
        base: bundle(&keys),
    };
    let mut r = cx.decision(122);
    set(
        &mut r.claims,
        "/sig_policy/cosigners",
        json!([{"alg": "ES256", "kid": keys.decider_alt.kid, "role": "bank", "required": true}]),
    );
    r.signatures.push(SigPlan::new(&keys.decider_alt));
    let report = verify(&on(&cx, r), |_| {});
    assert_eq!(report.result, Result3::Invalid, "{:?}", report.checks);
    assert_eq!(failure(&report), Some(("keys", Code::KeyUnknown)));
}

#[test]
fn the_signature_of_the_decision_signer_is_not_a_cosignature() {
    let keys = Keys::new();
    let cx = Ctx {
        keys: &keys,
        base: bundle(&keys),
    };
    let mut r = cx.decision(123);
    set(
        &mut r.claims,
        "/sig_policy/cosigners",
        json!([{"alg": "ES256", "kid": keys.decider.kid, "role": "executor", "required": true}]),
    );
    r.signatures.push(SigPlan::new(&keys.decider));
    let report = verify(&on(&cx, r), |_| {});
    assert_eq!(report.result, Result3::Invalid, "{:?}", report.checks);
    assert_eq!(failure(&report), Some(("sig_policy", Code::SigPolicyUnmet)));
}

#[test]
fn one_key_never_satisfies_two_cosigner_entries_or_a_signer() {
    let keys = Keys::new();
    let cx = Ctx {
        keys: &keys,
        base: bundle(&keys),
    };
    let mut r = cx.decision(124);
    set(
        &mut r.claims,
        "/sig_policy/cosigners",
        json!([
            {"alg": "ES256", "kid": keys.cosigner.kid, "role": "bank", "required": true},
            {"alg": "ES256", "kid": keys.cosigner.kid, "role": "auditor", "required": true}
        ]),
    );
    r.signatures.push(SigPlan::new(&keys.cosigner));
    r.signatures.push(SigPlan::new(&keys.cosigner));
    let vector = on(&cx, r).with_bundle(cosigner_bundle(&keys, "bank", |_| {}));
    let report = verify(&vector, |_| {});
    assert_eq!(report.result, Result3::Invalid, "{:?}", report.checks);
    assert_eq!(failure(&report), Some(("sig_policy", Code::SigPolicyUnmet)));

    let mut r = cx.decision(125);
    set(
        &mut r.claims,
        "/sig_policy/cosigners",
        json!([{"alg": "ES256", "kid": keys.issuer_es256.kid, "role": "bank", "required": true}]),
    );
    r.signatures.push(SigPlan::new(&keys.issuer_es256));
    let report = verify(&on(&cx, r), |_| {});
    assert_eq!(failure(&report), Some(("sig_policy", Code::SigPolicyUnmet)));
}

#[test]
fn a_cosigner_signature_that_is_repeated_is_unexpected() {
    let keys = Keys::new();
    let cx = Ctx {
        keys: &keys,
        base: bundle(&keys),
    };
    let mut r = cosigned(&cx, 126, "bank");
    r.signatures.push(SigPlan::new(&keys.cosigner));
    let vector = on(&cx, r).with_bundle(cosigner_bundle(&keys, "bank", |_| {}));
    let report = verify(&vector, |_| {});
    assert_eq!(failure(&report), Some(("sig_policy", Code::SigUnexpected)));
}

#[test]
fn the_issuer_scope_is_an_exact_set_without_repeats() {
    let keys = Keys::new();
    let cx = Ctx {
        keys: &keys,
        base: bundle(&keys),
    };
    let scope = |names: &[&str]| Value::Array(names.iter().map(|n| (*n).into()).collect());
    let mut r = decision_receipt(&keys, &spec(130, |s| s.mode = "issuer_verdict"));
    set(
        &mut r.claims,
        "/sig_policy/issuer_scope",
        scope(&[
            "header",
            "header",
            "evidence",
            "policy",
            "nullifiers",
            "status",
            "sub",
            "aud",
        ]),
    );
    let report = verify(&on(&cx, r), |_| {});
    assert_eq!(report.result, Result3::Invalid, "{:?}", report.checks);
    assert_eq!(
        failure(&report),
        Some(("decision_signer", Code::IssuerScope))
    );

    let mut r = cx.decision(131);
    set(
        &mut r.claims,
        "/sig_policy/issuer_scope",
        scope(&[
            "header",
            "header",
            "evidence",
            "policy",
            "nullifiers",
            "status",
            "sub",
        ]),
    );
    let report = verify(&on(&cx, r), |_| {});
    assert_eq!(report.result, Result3::Invalid, "{:?}", report.checks);
    assert_eq!(
        failure(&report),
        Some(("decision_signer", Code::IssuerScope))
    );

    let mut r = cx.decision(132);
    set(
        &mut r.claims,
        "/sig_policy/issuer_scope",
        scope(&[
            "aud",
            "sub",
            "status",
            "nullifiers",
            "policy",
            "evidence",
            "header",
        ]),
    );
    assert_eq!(verify(&on(&cx, r), |_| {}).result, Result3::Valid);
}

#[test]
fn the_signatures_are_the_classical_one_first_and_ml_dsa_65_second() {
    let keys = Keys::new();
    let cx = Ctx {
        keys: &keys,
        base: bundle(&keys),
    };
    let mut r = cx.decision(133);
    set(
        &mut r.claims,
        "/sig_policy/required_algs",
        json!(["ML-DSA-65", "ES256"]),
    );
    let signers = r.claims["sig_policy"]["signers"].clone();
    set(
        &mut r.claims,
        "/sig_policy/signers",
        json!([signers[1].clone(), signers[0].clone()]),
    );
    r.signatures.swap(0, 1);
    let report = verify(&on(&cx, r), |_| {});
    assert_eq!(report.result, Result3::Invalid, "{:?}", report.checks);
    assert_eq!(failure(&report), Some(("sig_policy", Code::SigPolicyUnmet)));
}

#[test]
fn an_authorization_receipt_has_no_issuer_scope_that_includes_a_decision() {
    let keys = Keys::new();
    let cx = Ctx {
        keys: &keys,
        base: bundle(&keys),
    };
    let mut r = authorization_receipt(&keys, 134);
    set(
        &mut r.claims,
        "/sig_policy/issuer_scope",
        json!(["decision"]),
    );
    let report = verify(&on(&cx, r), |_| {});
    assert_eq!(report.result, Result3::Invalid, "{:?}", report.checks);
    assert_eq!(
        failure(&report),
        Some(("decision_signer", Code::IssuerScope))
    );

    let mut r = authorization_receipt(&keys, 135);
    set(
        &mut r.claims,
        "/sig_policy/decision_signer",
        json!({"alg": "ES256", "kid": keys.decider.kid, "operator_id": "unknown-operator", "required": true}),
    );
    let report = verify(&on(&cx, r), |_| {});
    assert_eq!(failure(&report), Some(("payload", Code::Schema)));
}

#[test]
fn a_key_that_is_not_yet_valid_at_iat_is_rejected_and_one_valid_from_iat_is_not() {
    let keys = Keys::new();
    let cx = Ctx {
        keys: &keys,
        base: bundle(&keys),
    };
    for (nbf, valid) in [(IAT + 1, false), (IAT, true)] {
        let issuer = bundle_with(&keys, BUNDLE_IAT, |p| {
            set(p, "/issuers/0/keys/0/nbf", nbf);
        });
        let report = verify(&on(&cx, cx.decision(140)).with_bundle(issuer), |_| {});
        if valid {
            assert_eq!(report.result, Result3::Valid, "{:?}", report.checks);
        } else {
            assert_eq!(failure(&report), Some(("keys", Code::KeyNotValidAtIat)));
        }
        let decider = bundle_with(&keys, BUNDLE_IAT, |p| {
            set(p, "/deciders/0/keys/0/nbf", nbf);
        });
        let report = verify(&on(&cx, cx.decision(141)).with_bundle(decider), |_| {});
        if valid {
            assert_eq!(report.result, Result3::Valid, "{:?}", report.checks);
        } else {
            assert_eq!(
                failure(&report),
                Some(("decision_signer", Code::DecisionKeyNotValidAtIat))
            );
        }
        let cosigner = cosigner_bundle(&keys, "bank", |entry| {
            entry["nbf"] = nbf.into();
        });
        let report = verify(
            &on(&cx, cosigned(&cx, 142, "bank")).with_bundle(cosigner),
            |_| {},
        );
        if valid {
            assert_eq!(report.result, Result3::Valid, "{:?}", report.checks);
        } else {
            assert_eq!(failure(&report), Some(("keys", Code::KeyNotValidAtIat)));
        }
    }
}

#[test]
fn a_post_quantum_decision_signature_is_verified_whenever_it_is_present() {
    let keys = Keys::new();
    let cx = Ctx {
        keys: &keys,
        base: bundle(&keys),
    };
    let pq = Signer::ml_dsa("decider/bank-a-pq");
    let held = |keys: &Keys| {
        bundle_with(keys, BUNDLE_IAT, |p| {
            p["deciders"][0]["keys"]
                .as_array_mut()
                .expect("an array")
                .push(pq.entry(KEY_NBF, KEY_EXP));
        })
    };

    let mut r = cx.decision(150);
    r.decider_pq = Some(&pq);
    set(
        &mut r.claims,
        "/sig_policy/decision_signer/pq_alg",
        "ML-DSA-65",
    );
    let report = verify(&on(&cx, r).with_bundle(held(&keys)), |_| {});
    assert_eq!(report.result, Result3::Valid, "{:?}", report.checks);

    let mut r = cx.decision(151);
    r.decider_pq = Some(&pq);
    r.decision_signature = DecisionSignature::PostQuantumOverAnotherMessage;
    let report = verify(&on(&cx, r).with_bundle(held(&keys)), |_| {});
    assert_eq!(
        failure(&report),
        Some(("decision_signer", Code::DecisionSigInvalid))
    );

    let mut r = cx.decision(152);
    r.decider_pq = Some(&pq);
    let report = verify(&on(&cx, r), |_| {});
    assert_eq!(
        failure(&report),
        Some(("decision_signer", Code::DecisionKeyUnknown))
    );
}

#[test]
fn a_decision_signature_of_another_algorithm_than_the_decision_signer_declares_is_a_mismatch() {
    let keys = Keys::new();
    let cx = Ctx {
        keys: &keys,
        base: bundle(&keys),
    };
    let pq = Signer::ml_dsa("decider/bank-a-pq");
    let held = bundle_with(&keys, BUNDLE_IAT, |p| {
        p["deciders"][0]["keys"]
            .as_array_mut()
            .expect("an array")
            .push(pq.entry(KEY_NBF, KEY_EXP));
    });
    let mut r = cx.decision(153);
    r.decider = Some(&pq);
    set(&mut r.claims, "/decision/signed_by", pq.kid.clone());
    set(
        &mut r.claims,
        "/sig_policy/decision_signer/kid",
        pq.kid.clone(),
    );
    let report = verify(&on(&cx, r).with_bundle(held), |_| {});
    assert_eq!(
        failure(&report),
        Some(("decision_signer", Code::DecisionSignerMismatch))
    );
}

#[test]
fn an_eddsa_signer_fails_closed_at_the_key_before_any_signature_is_verified() {
    let keys = Keys::new();
    let cx = Ctx {
        keys: &keys,
        base: bundle(&keys),
    };
    let x = b64(&[
        0x58, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66,
        0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66,
        0x66, 0x66,
    ]);
    let kid = b64(&Sha256::digest(
        format!(r#"{{"crv":"Ed25519","kty":"OKP","x":"{x}"}}"#).as_bytes(),
    ));
    let held = bundle_with(&keys, BUNDLE_IAT, |p| {
        let mut entry = p["issuers"][0]["keys"][0].clone();
        entry["kid"] = kid.clone().into();
        entry["alg"] = "EdDSA".into();
        entry["jwk"] = json!({"kty": "OKP", "crv": "Ed25519", "alg": "EdDSA", "x": x});
        set(p, "/issuers/0/keys/0", entry);
    });
    let mut r = cx.decision(154);
    set(
        &mut r.claims,
        "/sig_policy/required_algs",
        json!(["EdDSA", "ML-DSA-65"]),
    );
    set(
        &mut r.claims,
        "/sig_policy/signers/0",
        json!({"alg": "EdDSA", "kid": kid}),
    );
    r.signatures[0] = SigPlan::new(&keys.issuer_es256)
        .set("alg", "EdDSA")
        .set("kid", kid.clone());
    let report = verify(&on(&cx, r).with_bundle(held), |_| {});
    assert_eq!(report.result, Result3::Invalid, "{:?}", report.checks);
    assert_eq!(failure(&report), Some(("keys", Code::KeyUnknown)));
    assert!(
        report
            .checks
            .iter()
            .all(|check| !check.id.starts_with("signature."))
    );
}

#[test]
fn a_disclosed_claim_that_collides_with_a_plain_claim_or_another_disclosure_is_rejected() {
    let keys = Keys::new();
    let cx = Ctx {
        keys: &keys,
        base: bundle(&keys),
    };
    let on_aud = custom_disclosure(&json!([salt(16), "aud", "urn:glemo:tenant:other"]));
    let on_sd = custom_disclosure(&json!([salt(16), "_sd", []]));
    let first = custom_disclosure(
        &json!([salt(16), "posture", {"risk_state": "normal", "signals_hash": opaque("signals")}]),
    );
    let second = custom_disclosure(
        &json!([salt(17), "posture", {"risk_state": "normal", "signals_hash": opaque("signals")}]),
    );
    for (n, extra) in [
        (160, vec![&on_aud]),
        (161, vec![&on_sd]),
        (162, vec![&first, &second]),
    ] {
        let report = verify(&on(&cx, disclosed(&keys, n, &extra)), |_| {});
        assert_eq!(report.result, Result3::Invalid, "{n}: {:?}", report.checks);
        assert_eq!(
            failure(&report),
            Some(("disclosures", Code::DisclosureCollision)),
            "{n}"
        );
    }
}

#[test]
fn a_salt_below_128_bits_is_a_warning() {
    let keys = Keys::new();
    let cx = Ctx {
        keys: &keys,
        base: bundle(&keys),
    };
    let short = custom_disclosure(
        &json!([salt(8), "posture", {"risk_state": "normal", "signals_hash": opaque("signals")}]),
    );
    let report = verify(&on(&cx, disclosed(&keys, 163, &[&short])), |_| {});
    assert_eq!(report.result, Result3::Valid, "{:?}", report.checks);
    assert_eq!(warnings(&report), [("disclosures", Code::SaltShort)]);
}

#[test]
fn an_element_disclosure_in_an_object_digest_is_rejected() {
    let keys = Keys::new();
    let cx = Ctx {
        keys: &keys,
        base: bundle(&keys),
    };
    let element = custom_disclosure(&json!([salt(16), "posture"]));
    let report = verify(&on(&cx, disclosed(&keys, 164, &[&element])), |_| {});
    assert_eq!(
        failure(&report),
        Some(("disclosures", Code::DisclosureDigest))
    );
    let wrong = custom_disclosure(&json!([salt(16), "posture", 1, 2]));
    let report = verify(&on(&cx, disclosed(&keys, 165, &[&wrong])), |_| {});
    assert_eq!(
        failure(&report),
        Some(("disclosures", Code::DisclosureDigest))
    );
}

#[test]
fn a_disclosed_value_is_checked_with_the_validator_of_its_claim() {
    let keys = Keys::new();
    let cx = Ctx {
        keys: &keys,
        base: bundle(&keys),
    };
    let cases = [
        ("sub", json!("alice")),
        ("agent", json!({"id": "not a uri"})),
        ("delegator", json!({"type": 7})),
        ("posture", json!("calm")),
    ];
    for (n, (name, value)) in (170..).zip(cases) {
        let bad = custom_disclosure(&json!([salt(16), name, value]));
        let mut r = disclosed(&keys, n, &[]);
        if name == "sub" {
            let replaced = r.disclosures.pop().expect("the sub disclosure");
            let replaced = Value::from(hash_b64(replaced.as_bytes()));
            r.claims["_sd"]
                .as_array_mut()
                .expect("an array")
                .retain(|digest| *digest != replaced);
        }
        r.claims["_sd"]
            .as_array_mut()
            .expect("an array")
            .push(bad.digest.clone().into());
        r.disclosures.push(bad.encoded.clone());
        let report = verify(&on(&cx, r), |_| {});
        assert_eq!(
            report.result,
            Result3::Invalid,
            "{name}: {:?}",
            report.checks
        );
        assert_eq!(
            failure(&report),
            Some(("disclosures", Code::Schema)),
            "{name}"
        );
    }
    let mut r = disclosed(&keys, 180, &[]);
    let mismatched = custom_disclosure(&json!([salt(16), "value", "text"]));
    r.claims["evidence"][0]["selectors"][0]["_sd"] = json!([mismatched.digest]);
    r.disclosures[0] = mismatched.encoded;
    let report = verify(&on(&cx, r), |_| {});
    assert_eq!(failure(&report), Some(("disclosures", Code::Schema)));
}

#[test]
fn a_mandate_chain_and_an_agent_identity_are_not_verified_by_a_receipt_check() {
    let keys = Keys::new();
    let cx = Ctx {
        keys: &keys,
        base: bundle(&keys),
    };
    let vector = on(&cx, authorization_receipt(&keys, 112));
    let report = verify(&vector, |_| {});
    assert_eq!(report.result, Result3::Valid, "{:?}", report.checks);
    let chain: [&[u8]; 1] = [b"mandate"];
    let bundle = trust_bundle(&vector);
    let mut inputs = Inputs::new(&bundle);
    inputs.mandate_chain = &chain;
    inputs.agent_identity = Some(glemo_verify_core::AgentIdentity::Wit("a.b.c"));
    let report = verify_receipt(&vector.receipt, &inputs, &vector.options.verify_options());
    assert_eq!(report.result, Result3::Indeterminate);
    for id in ["mandate_chain", "agent_identity"] {
        let check = report.checks.iter().find(|c| c.id == id).expect("a check");
        assert_eq!(check.status, CheckStatus::Unsupported);
    }
}

fn disclosable(name: &str) -> Value {
    match name {
        "sub" => json!(crate::receipt::pseudonym("acme-pay", "customer-1", "kind")),
        "agent" => json!({
            "id": "spiffe://agents.acme-pay.example/payments/bot-7",
            "jkt": opaque("agent-jkt"),
            "trust_domain": "agents.acme-pay.example"
        }),
        "delegator" => json!({
            "type": "user",
            "id": crate::receipt::pseudonym("acme-pay", "customer-1", "kind")
        }),
        "posture" => json!({"risk_state": "normal", "signals_hash": opaque("signals")}),
        "authorization" => json!({
            "ad_index": 0,
            "action": "pay",
            "amount": 248_500,
            "currency": "USD",
            "counterparty_id_hash": opaque("counterparty"),
            "location": "https://api.bank.example/payments/v1",
            "cumulative_after": 248_500,
            "count_after": 1
        }),
        "mandate" => mandate(),
        _ => json!({"id": "https://executor.example"}),
    }
}

/// A decision receipt of `n` without its own disclosure of `sub`, which a test may replace.
fn without_sub<'k>(keys: &'k Keys, n: u64) -> Receipt<'k> {
    let mut r = decision_receipt(keys, &Spec::new(n));
    let own = r.disclosures.pop().expect("the sub disclosure");
    let own = Value::from(hash_b64(own.as_bytes()));
    r.claims["_sd"]
        .as_array_mut()
        .expect("an array")
        .retain(|digest| *digest != own);
    r
}

fn verdict(report: &Report) -> (Result3, Option<Code>) {
    (report.result, report.code())
}

#[test]
fn a_disclosed_claim_obeys_the_same_rules_as_its_plain_form() {
    let keys = Keys::new();
    let cx = Ctx {
        keys: &keys,
        base: bundle(&keys),
    };
    for (n, name) in (300..).zip([
        "sub",
        "agent",
        "delegator",
        "posture",
        "authorization",
        "mandate",
        "payee_check",
        "sca",
        "executor",
        "terms",
    ]) {
        let value = disclosable(name);
        let mut plain = without_sub(&keys, n);
        set(&mut plain.claims, &format!("/{name}"), value.clone());
        let plain = verify(&on(&cx, plain), |_| {});

        let mut hidden = without_sub(&keys, n);
        let disclosure = custom_disclosure(&json!([salt(16), name, value]));
        hidden.claims["_sd"]
            .as_array_mut()
            .expect("an array")
            .push(disclosure.digest.clone().into());
        hidden.disclosures.push(disclosure.encoded);
        let hidden = verify(&on(&cx, hidden), |_| {});

        assert_eq!(
            verdict(&hidden).0,
            verdict(&plain).0,
            "{name}: plain {:?} disclosed {:?}",
            plain
                .checks
                .iter()
                .filter(|c| c.status == CheckStatus::Fail)
                .collect::<Vec<_>>(),
            hidden
                .checks
                .iter()
                .filter(|c| c.status == CheckStatus::Fail)
                .collect::<Vec<_>>(),
        );
        assert_eq!(verdict(&hidden).1, verdict(&plain).1, "{name}");
    }
}

#[test]
fn a_disclosed_authorization_is_not_valid_in_a_decision_receipt() {
    let keys = Keys::new();
    let cx = Ctx {
        keys: &keys,
        base: bundle(&keys),
    };
    let disclosure = custom_disclosure(&json!([
        salt(16),
        "authorization",
        disclosable("authorization")
    ]));
    let report = verify(&on(&cx, disclosed(&keys, 310, &[&disclosure])), |_| {});
    assert_eq!(report.result, Result3::Invalid, "{:?}", report.checks);
    assert_eq!(failure(&report), Some(("disclosures", Code::Schema)));
    assert!(report.claims.is_none());
}

#[test]
fn an_array_element_disclosure_is_not_allowed_anywhere() {
    let keys = Keys::new();
    let element = custom_disclosure(&json!([salt(16), "disclosed"]));
    for (n, place) in [
        (320, "/ext"),
        (321, "/settlement_hint"),
        (322, "/policy/extra"),
    ] {
        let placeholder = json!({"...": element.digest});
        let vector = {
            let cx = Ctx {
                keys: &keys,
                base: bundle(&keys),
            };
            let mut r = decision_receipt(&keys, &Spec::new(n));
            let value = if place == "/ext" {
                json!({"com.example.list": [placeholder]})
            } else {
                json!([placeholder])
            };
            set(&mut r.claims, place, value);
            r.disclosures.push(element.encoded.clone());
            on(&cx, r)
        };
        let report = verify(&vector, |_| {});
        assert_eq!(
            report.result,
            Result3::Invalid,
            "{place}: {:?}",
            report.checks
        );
        assert_eq!(
            failure(&report),
            Some(("disclosures", Code::Schema)),
            "{place}"
        );
    }
}

#[test]
fn a_misplaced_sd_is_decided_the_same_with_or_without_disclosures() {
    let keys = Keys::new();
    let cx = Ctx {
        keys: &keys,
        base: bundle(&keys),
    };
    for (n, carries) in [(330, true), (331, false)] {
        let mut r = decision_receipt(&keys, &Spec::new(n));
        set(
            &mut r.claims,
            "/policy/extra",
            json!({"_sd": [opaque("stray digest")]}),
        );
        if !carries {
            r.disclosures.clear();
            r.claims["_sd"] = json!([opaque("decoy")]);
        }
        let report = verify(&on(&cx, r), |_| {});
        assert_eq!(
            report.result,
            Result3::Invalid,
            "{carries}: {:?}",
            report.checks
        );
        assert_eq!(
            failure(&report),
            Some(("disclosures", Code::Schema)),
            "{carries}"
        );
    }
}

#[test]
fn a_digest_that_repeats_is_rejected_even_when_nothing_discloses_it() {
    let keys = Keys::new();
    let twice = json!({"...": opaque("a decoy")});
    let cx = Ctx {
        keys: &keys,
        base: bundle(&keys),
    };
    let mut r = decision_receipt(&keys, &Spec::new(340));
    set(
        &mut r.claims,
        "/ext",
        json!({"com.example.list": [twice.clone(), twice]}),
    );
    r.disclosures.clear();
    let report = verify(&on(&cx, r), |_| {});
    assert_eq!(
        failure(&report),
        Some(("disclosures", Code::DisclosureDigest))
    );

    let mut r = decision_receipt(&keys, &Spec::new(341));
    let top = r.claims["_sd"][1].clone();
    set(
        &mut r.claims,
        "/ext",
        json!({"com.example.list": [{"...": top}]}),
    );
    let report = verify(&on(&cx, r), |_| {});
    assert_eq!(
        failure(&report),
        Some(("disclosures", Code::DisclosureDigest))
    );
}

fn decoded(encoded: &str) -> Value {
    let bytes = glemo_formats::base64url::decode(encoded).expect("base64url");
    serde_json::from_slice(&bytes).expect("a JSON disclosure")
}

/// Removes from `r` the disclosure named `name` and its digest, and returns the disclosed value.
fn withdraw(r: &mut Receipt<'_>, name: &str) -> Value {
    let index = r
        .disclosures
        .iter()
        .position(|encoded| decoded(encoded)[1] == json!(name))
        .expect("a disclosure of that name");
    let encoded = r.disclosures.remove(index);
    let digest = Value::from(hash_b64(encoded.as_bytes()));
    r.claims["_sd"]
        .as_array_mut()
        .expect("an array")
        .retain(|listed| *listed != digest);
    decoded(&encoded)[2].clone()
}

/// Keeps in the top-level `_sd` of `r` only the digests of the disclosures it carries, so that no digest is left
/// that could hide a claim, and then appends `decoys` digests that no disclosure matches.
fn only_disclosed(r: &mut Receipt<'_>, decoys: usize) {
    let carried: Vec<Value> = r
        .disclosures
        .iter()
        .map(|encoded| Value::from(hash_b64(encoded.as_bytes())))
        .collect();
    let sd = r.claims["_sd"].as_array_mut().expect("an array");
    sd.retain(|listed| carried.contains(listed));
    for index in 0..decoys {
        sd.push(opaque(&format!("decoy {index}")).into());
    }
}

/// Puts every top-level claim that `r` discloses in the clear, with `_sd` empty.
fn all_in_the_clear(r: &mut Receipt<'_>) {
    for name in ["sub", "agent", "delegator", "posture", "authorization"] {
        let carried = r
            .disclosures
            .iter()
            .any(|encoded| decoded(encoded)[1] == json!(name));
        if carried {
            let value = withdraw(r, name);
            r.claims[name] = value;
        }
    }
    r.claims["_sd"] = json!([]);
}

fn schema_failure(report: &Report, at: &str, case: &str) {
    assert_eq!(
        report.result,
        Result3::Invalid,
        "{case}: {:?}",
        report.checks
    );
    assert_eq!(failure(report), Some((at, Code::Schema)), "{case}");
    assert!(report.claims.is_none(), "{case}");
}

#[test]
fn a_required_claim_that_no_digest_can_hide_is_missing_even_when_the_others_are_disclosed() {
    let keys = Keys::new();
    let cx = Ctx {
        keys: &keys,
        base: bundle(&keys),
    };
    let missing: [&[&str]; 6] = [
        &["authorization"],
        &["agent"],
        &["delegator"],
        &["agent", "delegator"],
        &["delegator", "authorization"],
        &["agent", "delegator", "authorization"],
    ];
    for (n, names) in (350..).zip(missing) {
        let case = names.join("+");
        let mut hidden = authorization_receipt(&keys, n);
        for name in names {
            withdraw(&mut hidden, name);
        }
        only_disclosed(&mut hidden, 0);
        let hidden = verify(&on(&cx, hidden), |_| {});
        let step = if names.len() == 1 {
            "disclosures"
        } else {
            "payload"
        };
        schema_failure(&hidden, step, &case);

        let mut plain = authorization_receipt(&keys, n);
        for name in names {
            withdraw(&mut plain, name);
        }
        all_in_the_clear(&mut plain);
        let plain = verify(&on(&cx, plain), |_| {});
        schema_failure(&plain, "payload", &case);
        assert_eq!(verdict(&hidden), verdict(&plain), "{case}");
    }
}

#[test]
fn each_missing_required_claim_needs_its_own_digest_that_no_disclosure_matched() {
    let keys = Keys::new();
    let cx = Ctx {
        keys: &keys,
        base: bundle(&keys),
    };
    let missing: [&[&str]; 3] = [
        &["authorization"],
        &["agent", "authorization"],
        &["agent", "delegator", "authorization"],
    ];
    for (n, names) in (360..).zip(missing) {
        let m = names.len();
        for decoys in [m - 1, m] {
            let case = format!("{} with {decoys} digests left", names.join("+"));
            let mut r = authorization_receipt(&keys, n);
            for name in names {
                withdraw(&mut r, name);
            }
            only_disclosed(&mut r, decoys);
            let report = verify(&on(&cx, r), |_| {});
            if decoys < m {
                schema_failure(&report, "disclosures", &case);
            } else {
                assert_eq!(report.result, Result3::Valid, "{case}: {:?}", report.checks);
            }
        }
    }
}

#[test]
fn a_digest_whose_disclosure_is_withheld_may_hide_one_required_claim() {
    let keys = Keys::new();
    let cx = Ctx {
        keys: &keys,
        base: bundle(&keys),
    };
    let posture = custom_disclosure(&json!([salt(16), "posture", disclosable("posture")]));
    let withheld = |r: &mut Receipt<'_>| {
        r.claims["_sd"]
            .as_array_mut()
            .expect("an array")
            .push(posture.digest.clone().into());
    };

    let mut r = authorization_receipt(&keys, 370);
    withdraw(&mut r, "authorization");
    only_disclosed(&mut r, 0);
    withheld(&mut r);
    let report = verify(&on(&cx, r), |_| {});
    assert_eq!(report.result, Result3::Valid, "{:?}", report.checks);

    let mut r = authorization_receipt(&keys, 371);
    withdraw(&mut r, "authorization");
    withdraw(&mut r, "agent");
    only_disclosed(&mut r, 0);
    withheld(&mut r);
    let report = verify(&on(&cx, r), |_| {});
    schema_failure(
        &report,
        "disclosures",
        "agent+authorization behind one withheld digest",
    );

    let mut r = authorization_receipt(&keys, 372);
    for name in ["authorization", "agent"] {
        let index = r
            .disclosures
            .iter()
            .position(|encoded| decoded(encoded)[1] == json!(name))
            .expect("a disclosure of that name");
        r.disclosures.remove(index);
    }
    let decoy = Value::from(hash_b64(b"decoy/372/1"));
    r.claims["_sd"]
        .as_array_mut()
        .expect("an array")
        .retain(|listed| *listed != decoy);
    let report = verify(&on(&cx, r), |_| {});
    assert_eq!(report.result, Result3::Valid, "{:?}", report.checks);
}

#[test]
fn a_required_claim_in_the_clear_needs_no_digest_and_a_missing_one_still_does() {
    let keys = Keys::new();
    let cx = Ctx {
        keys: &keys,
        base: bundle(&keys),
    };
    for (n, decoys) in [(380, 0), (381, 1)] {
        let mut r = authorization_receipt(&keys, n);
        let agent = withdraw(&mut r, "agent");
        r.claims["agent"] = agent;
        withdraw(&mut r, "authorization");
        only_disclosed(&mut r, decoys);
        let report = verify(&on(&cx, r), |_| {});
        if decoys == 0 {
            schema_failure(&report, "disclosures", "agent plain, authorization missing");
        } else {
            assert_eq!(report.result, Result3::Valid, "{:?}", report.checks);
        }
    }
    let mut r = authorization_receipt(&keys, 382);
    let authorization = withdraw(&mut r, "authorization");
    r.claims["authorization"] = authorization;
    only_disclosed(&mut r, 0);
    let report = verify(&on(&cx, r), |_| {});
    assert_eq!(report.result, Result3::Valid, "{:?}", report.checks);
}

#[test]
fn a_decision_receipt_requires_none_of_the_disclosable_claims() {
    let keys = Keys::new();
    let cx = Ctx {
        keys: &keys,
        base: bundle(&keys),
    };
    let agent = custom_disclosure(&json!([salt(16), "agent", disclosable("agent")]));
    let delegator = custom_disclosure(&json!([salt(16), "delegator", disclosable("delegator")]));
    let mut r = disclosed(&keys, 390, &[&agent, &delegator]);
    only_disclosed(&mut r, 0);
    let report = verify(&on(&cx, r), |_| {});
    assert_eq!(report.result, Result3::Valid, "{:?}", report.checks);

    let mut r = decision_receipt(&keys, &Spec::new(391));
    only_disclosed(&mut r, 0);
    let report = verify(&on(&cx, r), |_| {});
    assert_eq!(report.result, Result3::Valid, "{:?}", report.checks);

    let mut r = without_sub(&keys, 392);
    only_disclosed(&mut r, 0);
    let report = verify(&on(&cx, r), |_| {});
    assert_eq!(report.result, Result3::Valid, "{:?}", report.checks);
}

#[test]
fn a_selector_value_is_disclosed_or_left_behind_a_digest() {
    let keys = Keys::new();
    let cx = Ctx {
        keys: &keys,
        base: bundle(&keys),
    };
    let value_of = |r: &Receipt<'_>| -> usize {
        let digest = r.claims["evidence"][0]["selectors"][0]["_sd"][0].clone();
        r.disclosures
            .iter()
            .position(|encoded| digest == hash_b64(encoded.as_bytes()))
            .expect("the disclosure of the selector value")
    };

    let mut r = decision_receipt(&keys, &Spec::new(395));
    let index = value_of(&r);
    r.disclosures.remove(index);
    let report = verify(&on(&cx, r), |_| {});
    assert_eq!(
        report.result,
        Result3::Valid,
        "withheld: {:?}",
        report.checks
    );

    let mut r = decision_receipt(&keys, &Spec::new(396));
    r.claims["evidence"][0]["selectors"][0]["_sd"]
        .as_array_mut()
        .expect("an array")
        .push(opaque("selector decoy").into());
    let report = verify(&on(&cx, r), |_| {});
    assert_eq!(report.result, Result3::Valid, "decoy: {:?}", report.checks);

    let mut r = decision_receipt(&keys, &Spec::new(397));
    let index = value_of(&r);
    r.disclosures.remove(index);
    let note = custom_disclosure(&json!([salt(16), "note", 1]));
    r.claims["evidence"][0]["selectors"][0]["_sd"] = json!([note.digest]);
    r.disclosures.push(note.encoded);
    let report = verify(&on(&cx, r), |_| {});
    schema_failure(
        &report,
        "disclosures",
        "the only digest of a selector names another member",
    );
}

fn payload_hash_of(receipt: &[u8]) -> String {
    let envelope = glemo_formats::envelope::Envelope::parse(receipt).expect("a receipt");
    hash_b64(envelope.payload())
}

#[test]
fn prev_is_accepted_only_for_the_previous_receipt_of_the_same_transaction() {
    let keys = Keys::new();
    let cx = Ctx {
        keys: &keys,
        base: bundle(&keys),
    };
    let previous = cx.decision(400);
    let (previous_jti, previous_txn) = (
        previous.claims["jti"].clone(),
        previous.claims["txn"].clone(),
    );
    let previous = previous.seal();
    let hash = payload_hash_of(&previous);

    let prev_check = |txn: Value, hash: &str| {
        let mut r = cx.decision(401);
        set(&mut r.claims, "/txn", txn);
        set(
            &mut r.claims,
            "/prev",
            json!({"jti": previous_jti, "payload_hash": hash}),
        );
        let vector = on(&cx, r).with_input("prev.json", previous.clone());
        let report = verify(&vector, |_| {});
        let check = report
            .checks
            .iter()
            .find(|check| check.id == "prev")
            .expect("the prev check");
        (check.status, check.code)
    };
    assert_eq!(
        prev_check(previous_txn.clone(), &hash),
        (CheckStatus::Pass, None)
    );
    assert_eq!(
        prev_check(json!("another transaction"), &hash),
        (CheckStatus::Warn, Some(Code::PrevMismatch))
    );
    assert_eq!(
        prev_check(previous_txn, &opaque("another receipt")),
        (CheckStatus::Warn, Some(Code::PrevMismatch))
    );
}

#[test]
fn a_receipt_expires_after_exp_plus_the_skew() {
    let keys = Keys::new();
    let cx = Ctx {
        keys: &keys,
        base: bundle(&keys),
    };
    let exp = IAT + 1_000;
    let mut r = cx.decision(402);
    set(&mut r.claims, "/exp", exp);
    let mut vector = on(&cx, r);
    vector.options = Options::at(exp + 300);
    assert_eq!(verify(&vector, |_| {}).result, Result3::Valid);
    vector.options = Options::at(exp + 301);
    let report = verify(&vector, |_| {});
    assert_eq!(failure(&report), Some(("time", Code::TimeExp)));
}

#[test]
fn a_key_is_valid_at_iat_up_to_and_including_its_exp() {
    let keys = Keys::new();
    let cx = Ctx {
        keys: &keys,
        base: bundle(&keys),
    };
    for (exp, valid) in [(IAT - 1, false), (IAT, true)] {
        let issuer = bundle_with(&keys, BUNDLE_IAT, |p| {
            set(p, "/issuers/0/keys/0/exp", exp);
        });
        let report = verify(&on(&cx, cx.decision(403)).with_bundle(issuer), |_| {});
        if valid {
            assert_eq!(report.result, Result3::Valid, "{:?}", report.checks);
        } else {
            assert_eq!(failure(&report), Some(("keys", Code::KeyNotValidAtIat)));
        }
        let decider = bundle_with(&keys, BUNDLE_IAT, |p| {
            set(p, "/deciders/0/keys/0/exp", exp);
        });
        let report = verify(&on(&cx, cx.decision(404)).with_bundle(decider), |_| {});
        if valid {
            assert_eq!(report.result, Result3::Valid, "{:?}", report.checks);
        } else {
            assert_eq!(
                failure(&report),
                Some(("decision_signer", Code::DecisionKeyNotValidAtIat))
            );
        }
    }
}

#[test]
fn a_decider_key_of_another_algorithm_than_the_decision_signature_claims_is_a_mismatch() {
    let keys = Keys::new();
    let cx = Ctx {
        keys: &keys,
        base: bundle(&keys),
    };
    let mut impostor = Signer::ml_dsa("decider/bank-a-impostor");
    let entry = impostor.entry(KEY_NBF, KEY_EXP);
    let held = bundle_with(&keys, BUNDLE_IAT, |p| {
        p["deciders"][0]["keys"]
            .as_array_mut()
            .expect("an array")
            .push(entry);
    });
    impostor.alg = "ES256";
    let mut r = cx.decision(405);
    r.decider = Some(&impostor);
    set(&mut r.claims, "/decision/signed_by", impostor.kid.clone());
    set(
        &mut r.claims,
        "/sig_policy/decision_signer/kid",
        impostor.kid.clone(),
    );
    let report = verify(&on(&cx, r).with_bundle(held), |_| {});
    assert_eq!(
        failure(&report),
        Some(("decision_signer", Code::AlgMismatch))
    );
}

fn detail_of_failure(report: &Report) -> &str {
    report
        .checks
        .iter()
        .find(|check| check.status == CheckStatus::Fail)
        .map(|check| check.detail.as_str())
        .expect("a failed check")
}

#[test]
fn each_required_alg_is_the_alg_of_exactly_one_signer_and_is_listed_once() {
    let keys = Keys::new();
    let cx = Ctx {
        keys: &keys,
        base: bundle(&keys),
    };
    let mut r = cx.decision(406);
    set(
        &mut r.claims,
        "/sig_policy/required_algs",
        json!(["ES256", "ES256", "ML-DSA-65"]),
    );
    let report = verify(&on(&cx, r), |_| {});
    assert_eq!(failure(&report), Some(("sig_policy", Code::SigPolicyUnmet)));
    assert!(
        detail_of_failure(&report).contains("required_algs[1]"),
        "{}",
        detail_of_failure(&report)
    );

    let mut r = cx.decision(407);
    let signers = r.claims["sig_policy"]["signers"].clone();
    set(
        &mut r.claims,
        "/sig_policy/signers",
        json!([
            signers[0].clone(),
            signers[1].clone(),
            {"alg": "ES256", "kid": keys.issuer_es256_alt.kid}
        ]),
    );
    r.signatures.push(SigPlan::new(&keys.issuer_es256_alt));
    let report = verify(&on(&cx, r), |_| {});
    assert_eq!(failure(&report), Some(("sig_policy", Code::SigPolicyUnmet)));
    assert!(
        detail_of_failure(&report).contains("required_algs[0]"),
        "{}",
        detail_of_failure(&report)
    );
}

#[test]
fn the_signers_are_the_classical_algorithm_and_then_ml_dsa_65_with_nothing_between() {
    let keys = Keys::new();
    let cx = Ctx {
        keys: &keys,
        base: bundle(&keys),
    };
    let between = "A".repeat(43);
    let mut r = cx.decision(408);
    let signers = r.claims["sig_policy"]["signers"].clone();
    set(
        &mut r.claims,
        "/sig_policy/signers",
        json!([
            signers[0].clone(),
            {"alg": "EdDSA", "kid": between},
            signers[1].clone()
        ]),
    );
    r.signatures.insert(
        1,
        SigPlan::new(&keys.issuer_es256)
            .set("alg", "EdDSA")
            .set("kid", between.clone()),
    );
    let report = verify(&on(&cx, r), |_| {});
    assert_eq!(failure(&report), Some(("sig_policy", Code::SigPolicyUnmet)));
    assert!(
        detail_of_failure(&report).contains("ES256 (or EdDSA) first and ML-DSA-65 second"),
        "{}",
        detail_of_failure(&report)
    );
}

fn generated_corpus() -> &'static crate::Corpus {
    static CORPUS: std::sync::LazyLock<crate::Corpus> = std::sync::LazyLock::new(crate::corpus);
    &CORPUS
}

fn presentation_file(id: &str, name: &str) -> Vec<u8> {
    let path = format!("TV-P/{id}/{name}");
    generated_corpus()
        .files()
        .get(&path)
        .unwrap_or_else(|| panic!("{path} is generated"))
        .clone()
}

fn presentation_receipt(id: &str) -> Value {
    serde_json::from_slice(&presentation_file(id, "input/receipt.json")).expect("a receipt")
}

fn verify_presentation(id: &str, receipt: &Value) -> Report {
    verify_presentation_as(id, receipt, |_| {})
}

fn verify_presentation_as(
    id: &str,
    receipt: &Value,
    edit: impl FnOnce(&mut VerifyOptions),
) -> Report {
    let pin: [u8; 32] = <base64ct::Base64UrlUnpadded as base64ct::Encoding>::decode_vec(
        String::from_utf8_lossy(&presentation_file(id, "input/pin")).trim(),
    )
    .expect("a pin")
    .try_into()
    .expect("32 bytes");
    let bundle = glemo_verify_core::trust::TrustBundle::from_anchor(
        &presentation_file(id, "input/trust.json"),
        &pin,
    )
    .expect("the pinned bundle");
    let options: Value =
        serde_json::from_slice(&presentation_file(id, "input/options.json")).expect("options");
    let mut verify = VerifyOptions::new(options["now"].as_u64().expect("now"));
    verify.expected_aud = options["expected_aud"].as_str().map(str::to_owned);
    verify.expected_nonce = options["expected_nonce"].as_str().map(str::to_owned);
    edit(&mut verify);
    verify_receipt(
        &serde_json::to_vec(receipt).expect("JSON"),
        &Inputs::new(&bundle),
        &verify,
    )
}

fn token_of(receipt: &Value) -> (Value, Value) {
    let text = receipt["signatures"][0]["header"]["kb_jwt"]
        .as_str()
        .expect("a kb_jwt");
    let parts: Vec<&str> = text.split('.').collect();
    let decode = |part: &str| -> Value {
        serde_json::from_slice(
            &<base64ct::Base64UrlUnpadded as base64ct::Encoding>::decode_vec(part).expect("b64"),
        )
        .expect("JSON")
    };
    (decode(parts[0]), decode(parts[1]))
}

/// A compact JWS that `signer` signs for real over `header` and `claims`.
fn mint(signer: &Signer, header: &Value, claims: &Value) -> String {
    let input = format!(
        "{}.{}",
        b64(&crate::bundle::canonical(header)),
        b64(&crate::bundle::canonical(claims))
    );
    format!("{input}.{}", b64(&signer.sign(input.as_bytes())))
}

fn public_jwk(signer: &Signer) -> Value {
    let mut jwk = signer.jwk.clone();
    jwk.as_object_mut().expect("an object").remove("alg");
    jwk
}

#[test]
fn the_key_binding_jwt_of_p_007_verifies_and_each_single_change_to_it_is_e_kb_jwt() {
    let receipt = presentation_receipt("P-007");
    let report = verify_presentation("P-007", &receipt);
    assert_eq!(report.result, Result3::Valid, "{:?}", report.checks);
    let check = report
        .checks
        .iter()
        .find(|check| check.id == "key_binding")
        .expect("a key binding check");
    assert_eq!(check.status, CheckStatus::Pass);

    let kb_failure = |receipt: &Value, cause: &str| {
        let report = verify_presentation("P-007", receipt);
        assert_eq!(report.result, Result3::Invalid, "{:?}", report.checks);
        assert!(
            detail_of_failure(&report).contains(cause),
            "{cause}: {}",
            detail_of_failure(&report)
        );
        failure(&report).map(|(id, code)| (id.to_owned(), code))
    };
    let expected = Some(("key_binding".to_owned(), Code::KbJwt));
    let (header, claims) = token_of(&receipt);

    let stranger = Signer::es256("holder/stranger");
    let mut other_key = receipt.clone();
    let mut other_header = header.clone();
    other_header["jwk"] = public_jwk(&stranger);
    other_key["signatures"][0]["header"]["kb_jwt"] = mint(&stranger, &other_header, &claims).into();
    assert_eq!(
        kb_failure(&other_key, "does not have the thumbprint cnf.jkt"),
        expected,
        "another holder key, named in the header"
    );

    let mut impostor = receipt.clone();
    impostor["signatures"][0]["header"]["kb_jwt"] = mint(&stranger, &header, &claims).into();
    assert_eq!(
        kb_failure(&impostor, "signature does not verify with the holder key"),
        expected,
        "another key signs, the holder key is named"
    );

    let mut moved = receipt.clone();
    let text = moved["signatures"][0]["header"]["kb_jwt"].take();
    moved["signatures"][0]["header"]
        .as_object_mut()
        .expect("a header")
        .remove("kb_jwt");
    moved["signatures"][1]["header"] = json!({"kb_jwt": text});
    assert_eq!(
        kb_failure(&moved, "signature other than the first"),
        expected,
        "the second signature's header"
    );

    let mut fewer = receipt.clone();
    let list = fewer["signatures"][0]["header"]["disclosures"]
        .as_array_mut()
        .expect("disclosures");
    assert!(list.len() >= 2);
    list.pop();
    assert_eq!(
        kb_failure(&fewer, "sd_hash is not the digest of the presentation"),
        expected,
        "one disclosure removed from the header"
    );

    let mut reordered = receipt.clone();
    reordered["signatures"][0]["header"]["disclosures"]
        .as_array_mut()
        .expect("disclosures")
        .reverse();
    assert_eq!(
        kb_failure(&reordered, "sd_hash is not the digest of the presentation"),
        expected,
        "the disclosures in another order"
    );
}

#[test]
fn the_receipt_of_p_007_without_its_key_binding_jwt_is_e_kb_required_unless_the_verifier_is_the_audience()
 {
    let mut receipt = presentation_receipt("P-007");
    receipt["signatures"][0]["header"]
        .as_object_mut()
        .expect("a header")
        .remove("kb_jwt");
    let report = verify_presentation("P-007", &receipt);
    assert_eq!(failure(&report), Some(("key_binding", Code::KbRequired)));
    assert_eq!(report.result, Result3::Invalid);

    let report = verify_presentation_as("P-007", &receipt, |options| options.i_am_audience = true);
    assert_eq!(report.result, Result3::Valid, "{:?}", report.checks);
    let check = report
        .checks
        .iter()
        .find(|check| check.id == "key_binding")
        .expect("a key binding check");
    assert_eq!(check.status, CheckStatus::Skipped);
}

fn pseudonym_from_bytes(cbor: &[u8]) -> String {
    format!("urn:glemo:sub:{}", b64(&Sha256::digest(cbor)))
}

#[test]
fn the_pseudonym_is_the_hash_of_the_deterministic_cbor_array_of_section_2_4() {
    let salt = Sha256::digest(b"glemo-test-salt-256/label");
    let mut expected = vec![0x84, 0x6c];
    expected.extend_from_slice(b"glemo/sub/v1");
    expected.push(0x68);
    expected.extend_from_slice(b"acme-pay");
    expected.push(0x6a);
    expected.extend_from_slice(b"customer-1");
    expected.extend_from_slice(&[0x58, 0x20]);
    expected.extend_from_slice(&salt);
    assert_eq!(
        crate::receipt::pseudonym("acme-pay", "customer-1", "label"),
        pseudonym_from_bytes(&expected)
    );
}

#[test]
fn the_pseudonym_puts_the_length_of_a_text_of_23_bytes_in_the_head_and_of_one_of_24_bytes_in_the_next_byte()
 {
    let salt = Sha256::digest(b"glemo-test-salt-256/label");
    let (short, long) = ("t".repeat(23), "t".repeat(24));
    for (tenant, head) in [(&short, vec![0x77]), (&long, vec![0x78, 0x18])] {
        let mut expected = vec![0x84, 0x6c];
        expected.extend_from_slice(b"glemo/sub/v1");
        expected.extend_from_slice(&head);
        expected.extend_from_slice(tenant.as_bytes());
        expected.push(0x6a);
        expected.extend_from_slice(b"customer-1");
        expected.extend_from_slice(&[0x58, 0x20]);
        expected.extend_from_slice(&salt);
        assert_eq!(
            crate::receipt::pseudonym(tenant, "customer-1", "label"),
            pseudonym_from_bytes(&expected),
            "a tenant of {} bytes",
            tenant.len()
        );
    }
}

const STATUS_ID: &str = "S-001";

fn status_vector_file(id: &str, name: &str) -> Vec<u8> {
    let path = format!("TV-S/{id}/{name}");
    generated_corpus()
        .files()
        .get(&path)
        .unwrap_or_else(|| panic!("{path} is generated"))
        .clone()
}

fn status_list_of(id: &str) -> Vec<u8> {
    let path = format!("TV-S/{id}/input/status-list.json");
    generated_corpus()
        .files()
        .get(&path)
        .cloned()
        .unwrap_or_else(|| status_vector_file(id, "input/status-list.jwt"))
}

fn status_options(id: &str) -> VerifyOptions {
    let options: Value =
        serde_json::from_slice(&status_vector_file(id, "input/options.json")).expect("options");
    let mut verify = VerifyOptions::new(options["now"].as_u64().expect("now"));
    verify.accept_suspended = options["accept_suspended"].as_bool().unwrap_or(false);
    verify.require_status = options["require_status"].as_bool().unwrap_or(false);
    verify.status_max_age = options["status_max_age"].as_u64();
    verify.historical = options["historical"].as_bool().unwrap_or(false);
    verify
}

/// The receipt of vector `id` verified with `list` as its status list token, under the options of the vector after
/// `edit`.
fn verify_status(id: &str, list: &[u8], edit: impl FnOnce(&mut VerifyOptions)) -> Report {
    let pin: [u8; 32] = <base64ct::Base64UrlUnpadded as base64ct::Encoding>::decode_vec(
        String::from_utf8_lossy(&status_vector_file(id, "input/pin")).trim(),
    )
    .expect("a pin")
    .try_into()
    .expect("32 bytes");
    let bundle = glemo_verify_core::trust::TrustBundle::from_anchor(
        &status_vector_file(id, "input/trust.json"),
        &pin,
    )
    .expect("the pinned bundle");
    let mut options = status_options(id);
    edit(&mut options);
    let mut inputs = Inputs::new(&bundle);
    inputs.status_list_token = Some(list);
    verify_receipt(
        &status_vector_file(id, "input/receipt.json"),
        &inputs,
        &options,
    )
}

fn status_claims_of(list: &[u8]) -> Value {
    let payload = if list.first() == Some(&b'{') {
        let object: Value = serde_json::from_slice(list).expect("a General token");
        object["payload"].as_str().expect("a payload").to_owned()
    } else {
        String::from_utf8_lossy(list)
            .split('.')
            .nth(1)
            .expect("a payload")
            .to_owned()
    };
    serde_json::from_slice(
        &<base64ct::Base64UrlUnpadded as base64ct::Encoding>::decode_vec(&payload).expect("b64"),
    )
    .expect("claims")
}

/// The General token `list` with its claims edited and every signature made again by `signers`, which keep the
/// protected headers of `list`, so that the one change is the only thing that is wrong.
fn resign(list: &[u8], signers: [&Signer; 2], edit: impl FnOnce(&mut Value)) -> Vec<u8> {
    let mut object: Value = serde_json::from_slice(list).expect("a General token");
    let mut claims = status_claims_of(list);
    edit(&mut claims);
    let payload = b64(&crate::bundle::canonical(&claims));
    object["payload"] = payload.clone().into();
    for (index, signer) in signers.iter().enumerate() {
        let protected = object["signatures"][index]["protected"]
            .as_str()
            .expect("protected")
            .to_owned();
        let signature = signer.sign(format!("{protected}.{payload}").as_bytes());
        object["signatures"][index]["signature"] = b64(&signature).into();
    }
    serde_json::to_vec(&object).expect("JSON")
}

fn status_signers() -> [Signer; 2] {
    [
        Signer::es256("status/es256"),
        Signer::ml_dsa("status/ml-dsa-65"),
    ]
}

fn resigned(list: &[u8], edit: impl FnOnce(&mut Value)) -> Vec<u8> {
    let [first, second] = status_signers();
    resign(list, [&first, &second], edit)
}

fn failed_at(report: &Report, id: &str, code: Code) {
    assert_eq!(report.result, Result3::Invalid, "{id}: {:?}", report.checks);
    assert_eq!(failure(report), Some((id, code)), "{:?}", report.checks);
}

#[test]
fn the_list_of_s_001_is_valid_and_each_single_change_to_it_is_e_status_token() {
    let list = status_list_of(STATUS_ID);
    let report = verify_status(STATUS_ID, &list, |_| {});
    assert_eq!(report.result, Result3::Valid, "{:?}", report.checks);
    let status = report.status.as_ref().expect("a state");
    assert_eq!(status.state, glemo_verify_core::StatusState::Valid);
    assert_eq!(status.as_of, Some(1_793_541_600));
    assert!(warnings(&report).is_empty());

    let uri = status_claims_of(&list)["sub"]
        .as_str()
        .expect("sub")
        .to_owned();
    let short = b64(&miniz_oxide::deflate::compress_to_vec_zlib(
        &[0_u8; 1_000],
        6,
    ));
    let stray = b64(b"not a zlib stream");
    type Edit = Box<dyn Fn(&mut Value)>;
    let edits: Vec<(&str, Edit)> = vec![
        ("a trailing slash", {
            let uri = uri.clone();
            Box::new(move |c| c["sub"] = format!("{uri}/").into())
        }),
        ("a capital letter", {
            let uri = uri.clone();
            Box::new(move |c| c["sub"] = uri.replace("status.glemo", "Status.glemo").into())
        }),
        ("another list", {
            let uri = uri.clone();
            Box::new(move |c| c["sub"] = uri.replace("/07", "/08").into())
        }),
        ("bits 1", Box::new(|c| c["status_list"]["bits"] = 1.into())),
        ("bits 3", Box::new(|c| c["status_list"]["bits"] = 3.into())),
        ("bits 4", Box::new(|c| c["status_list"]["bits"] = 4.into())),
        ("bits 8", Box::new(|c| c["status_list"]["bits"] = 8.into())),
        (
            "a life of a day and a second",
            Box::new(|c| c["exp"] = (1_793_541_600_u64 + 86_401).into()),
        ),
        (
            "exp at iat",
            Box::new(|c| c["exp"] = 1_793_541_600_u64.into()),
        ),
        ("a ttl of zero", Box::new(|c| c["ttl"] = 0.into())),
        (
            "no sig_policy",
            Box::new(|c| {
                c.as_object_mut().expect("claims").remove("sig_policy");
            }),
        ),
        (
            "an iat beyond the skew",
            Box::new(|c| {
                c["iat"] = (1_793_543_400_u64 + 301).into();
                c["exp"] = (1_793_543_400_u64 + 301 + 86_400).into();
            }),
        ),
        (
            "a stream that is not zlib",
            Box::new(move |c| c["status_list"]["lst"] = stray.clone().into()),
        ),
        (
            "an index beyond the list",
            Box::new(move |c| c["status_list"]["lst"] = short.clone().into()),
        ),
    ];
    for (what, edit) in edits {
        let changed = resigned(&list, edit);
        let report = verify_status(STATUS_ID, &changed, |_| {});
        assert_eq!(
            report.result,
            Result3::Invalid,
            "{what}: {:?}",
            report.checks
        );
        assert_eq!(
            failure(&report),
            Some(("status_token", Code::StatusToken)),
            "{what}: {:?}",
            report.checks
        );
        assert!(report.status.is_none(), "{what}: no state is claimed");
    }
}

#[test]
fn a_status_list_token_with_a_signature_that_is_not_the_right_one_is_e_status_token() {
    let list = status_list_of(STATUS_ID);
    let [status_es, status_ml] = status_signers();
    let issuer = [
        Signer::es256("issuer/es256"),
        Signer::ml_dsa("issuer/ml-dsa-65"),
    ];
    let log = [Signer::es256("log/es256"), Signer::ml_dsa("log/ml-dsa-65")];
    let cases: Vec<(&str, Vec<u8>)> = vec![
        (
            "the issuer keys sign",
            resign(&list, [&issuer[0], &issuer[1]], |_| {}),
        ),
        (
            "the log keys sign",
            resign(&list, [&log[0], &log[1]], |_| {}),
        ),
        (
            "the ML-DSA-65 key is the issuer's",
            resign(&list, [&status_es, &issuer[1]], |_| {}),
        ),
        (
            "the classical key is the log's",
            resign(&list, [&log[0], &status_ml], |_| {}),
        ),
    ];
    for (what, token) in cases {
        let report = verify_status(STATUS_ID, &token, |_| {});
        assert_eq!(report.result, Result3::Invalid, "{what}");
        assert_eq!(
            failure(&report),
            Some(("status_token", Code::StatusToken)),
            "{what}"
        );
    }
    for index in 0..2 {
        let mut object: Value = serde_json::from_slice(&list).expect("a General token");
        let signature = object["signatures"][index]["signature"]
            .as_str()
            .expect("signature");
        let mut bytes = <base64ct::Base64UrlUnpadded as base64ct::Encoding>::decode_vec(signature)
            .expect("b64");
        bytes[0] ^= 1;
        object["signatures"][index]["signature"] = b64(&bytes).into();
        let report = verify_status(
            STATUS_ID,
            &serde_json::to_vec(&object).expect("JSON"),
            |_| {},
        );
        assert_eq!(
            failure(&report),
            Some(("status_token", Code::StatusToken)),
            "signature {index}"
        );
    }
}

#[test]
fn the_nearest_passing_input_of_s_002_s_003_and_s_005_is_the_list_of_s_001() {
    let good = status_list_of(STATUS_ID);
    for (id, state, code) in [
        (
            "S-002",
            glemo_verify_core::StatusState::Invalid,
            Code::StatusInvalid,
        ),
        (
            "S-003",
            glemo_verify_core::StatusState::Suspended,
            Code::StatusSuspended,
        ),
        (
            "S-005",
            glemo_verify_core::StatusState::Consumed,
            Code::StatusConsumed,
        ),
    ] {
        for name in [
            "input/receipt.json",
            "input/trust.json",
            "input/pin",
            "input/options.json",
        ] {
            assert_eq!(
                status_vector_file(id, name),
                status_vector_file(STATUS_ID, name),
                "{id}"
            );
        }
        let report = verify_status(id, &good, |_| {});
        assert_eq!(report.result, Result3::Valid, "{id}: {:?}", report.checks);
        let report = verify_status(id, &status_list_of(id), |_| {});
        failed_at(&report, "status", code);
        assert_eq!(
            report.status.as_ref().map(|status| status.state),
            Some(state),
            "{id}"
        );
        assert!(
            report
                .status
                .as_ref()
                .is_some_and(|status| status.as_of.is_some()),
            "{id}"
        );
    }
}

#[test]
fn accepting_a_suspension_changes_s_003_into_s_004_and_nothing_else() {
    let suspended = status_list_of("S-003");
    assert_eq!(suspended, status_list_of("S-004"));
    let report = verify_status("S-003", &suspended, |_| {});
    failed_at(&report, "status", Code::StatusSuspended);
    let report = verify_status("S-004", &suspended, |options| {
        options.accept_suspended = false;
    });
    failed_at(&report, "status", Code::StatusSuspended);
    let report = verify_status("S-004", &suspended, |_| {});
    assert_eq!(report.result, Result3::Valid, "{:?}", report.checks);
    assert_eq!(
        warnings(&report),
        vec![("status", Code::StatusSuspendedAccepted)]
    );
    for id in ["S-002", "S-005"] {
        let report = verify_status(id, &status_list_of(id), |options| {
            options.accept_suspended = true;
        });
        assert_eq!(report.result, Result3::Invalid, "{id} is not softened");
    }
}

#[test]
fn a_list_is_stale_one_second_after_its_ttl_or_its_status_max_age_and_not_before() {
    let list = status_list_of(STATUS_ID);
    let at = |now: u64| move |options: &mut VerifyOptions| options.now = now;
    let report = verify_status(STATUS_ID, &list, at(1_793_541_600 + 3_600));
    assert_eq!(report.result, Result3::Valid);
    assert!(warnings(&report).is_empty(), "{:?}", report.checks);
    let report = verify_status(STATUS_ID, &list, at(1_793_541_600 + 3_601));
    assert_eq!(report.result, Result3::Valid);
    assert_eq!(
        warnings(&report),
        vec![("status_freshness", Code::StatusStale)]
    );
    assert!(
        report.status.is_some(),
        "a stale list still gives its state"
    );

    let stale = status_list_of("S-006");
    assert_eq!(stale, list);
    let report = verify_status("S-006", &stale, |_| {});
    assert_eq!(
        warnings(&report),
        vec![("status_freshness", Code::StatusStale)]
    );
    let report = verify_status("S-006", &stale, |options| {
        options.status_max_age = Some(86_400);
    });
    assert!(
        warnings(&report).is_empty(),
        "status_max_age wins over the ttl"
    );
    let report = verify_status(STATUS_ID, &list, |options| {
        options.status_max_age = Some(1_799);
    });
    assert_eq!(
        warnings(&report),
        vec![("status_freshness", Code::StatusStale)]
    );
    let report = verify_status(STATUS_ID, &list, |options| {
        options.status_max_age = Some(1_800);
    });
    assert!(warnings(&report).is_empty());
}

#[test]
fn a_list_that_has_expired_says_nothing_of_the_state_now_and_is_used_as_a_record_in_historical_mode()
 {
    let list = status_list_of(STATUS_ID);
    assert_eq!(status_list_of("S-007"), list);
    let exp = 1_793_628_000_u64;
    let report = verify_status("S-007", &list, |options| {
        options.now = exp + 300;
        options.require_status = false;
    });
    assert!(report.status.is_some(), "not expired within the skew");
    assert!(
        !warnings(&report)
            .iter()
            .any(|(_, code)| *code == Code::StatusUnknown)
    );

    let report = verify_status("S-007", &list, |options| options.require_status = false);
    assert_eq!(report.result, Result3::Valid, "{:?}", report.checks);
    let status = report
        .status
        .as_ref()
        .expect("the receipt and the list it names");
    assert_eq!(status.state, glemo_verify_core::StatusState::Unknown);
    assert_eq!(
        status.as_of, None,
        "no date is given to a state that was not read"
    );
    assert!(report.checks.iter().any(
        |check| check.code == Some(Code::StatusUnknown) && check.status == CheckStatus::Skipped
    ));
    let report = verify_status("S-007", &list, |_| {});
    assert_eq!(report.result, Result3::Indeterminate, "{:?}", report.checks);
    assert_eq!(report.exit_code(), 2);
    let report = verify_status("S-007", &list, |options| options.historical = true);
    assert_eq!(report.result, Result3::Valid, "{:?}", report.checks);
    assert!(
        report.status.is_some(),
        "a record in historical mode reads its state"
    );
    assert!(
        warnings(&report)
            .iter()
            .any(|(_, code)| *code == Code::StatusStale)
    );
}

#[test]
fn the_compact_token_of_s_009_is_accepted_with_a_warning_and_each_change_to_it_is_e_status_token() {
    let compact = status_list_of("S-009");
    let report = verify_status("S-009", &compact, |_| {});
    assert_eq!(report.result, Result3::Valid, "{:?}", report.checks);
    assert_eq!(
        warnings(&report),
        vec![("status_token", Code::StatusClassicalOnly)]
    );

    let text = String::from_utf8(compact).expect("text");
    let parts: Vec<&str> = text.split('.').collect();
    let mut claims = status_claims_of(text.as_bytes());
    let signer = Signer::es256("status/es256");
    let remint = |claims: &Value, signer: &Signer| {
        let input = format!("{}.{}", parts[0], b64(&crate::bundle::canonical(claims)));
        format!("{input}.{}", b64(&signer.sign(input.as_bytes()))).into_bytes()
    };
    assert_eq!(
        verify_status("S-009", &remint(&claims, &signer), |_| {}).result,
        Result3::Valid,
        "the token as the emitter makes it"
    );
    let mut with_policy = claims.clone();
    with_policy["sig_policy"] = json!({"signers": [{"alg": "ES256", "kid": parts[0]}]});
    let report = verify_status("S-009", &remint(&with_policy, &signer), |_| {});
    failed_at(&report, "status_token", Code::StatusToken);
    let report = verify_status(
        "S-009",
        &remint(&claims, &Signer::es256("issuer/es256")),
        |_| {},
    );
    failed_at(&report, "status_token", Code::StatusToken);
    claims["status_list"]["bits"] = 1.into();
    let report = verify_status("S-009", &remint(&claims, &signer), |_| {});
    failed_at(&report, "status_token", Code::StatusToken);
    let mut flipped = text.clone().into_bytes();
    let last = flipped.len() - 2;
    flipped[last] = if flipped[last] == b'A' { b'B' } else { b'A' };
    let report = verify_status("S-009", &flipped, |_| {});
    failed_at(&report, "status_token", Code::StatusToken);
}

#[test]
fn the_nearest_passing_input_of_s_011_to_s_014_and_s_017_is_s_001_and_each_fails_on_the_one_thing_it_names()
 {
    let good = status_list_of(STATUS_ID);
    for id in ["S-011", "S-012", "S-013", "S-014", "S-017"] {
        let report = verify_status(id, &good, |_| {});
        if id == "S-014" {
            failed_at(&report, "status_token", Code::StatusToken);
            assert_eq!(status_list_of(id), good, "the token is S-001's");
            continue;
        }
        assert_eq!(report.result, Result3::Valid, "{id}: {:?}", report.checks);
        let report = verify_status(id, &status_list_of(id), |_| {});
        failed_at(&report, "status_token", Code::StatusToken);
        assert!(report.status.is_none(), "{id}");
    }
    assert_ne!(
        status_vector_file("S-014", "input/trust.json"),
        status_vector_file(STATUS_ID, "input/trust.json"),
        "the bundle is the one thing that differs"
    );
}

#[test]
fn accept_suspended_accepts_only_a_suspension_and_a_compact_token_with_a_policy_is_never_accepted()
{
    for (id, code) in [
        ("S-015", Code::StatusInvalid),
        ("S-016", Code::StatusConsumed),
    ] {
        let list = status_list_of(id);
        let report = verify_status(id, &list, |_| {});
        failed_at(&report, "status", code);
        let report = verify_status(id, &list, |options| options.accept_suspended = false);
        failed_at(&report, "status", code);
        let good = verify_status(id, &status_list_of(STATUS_ID), |_| {});
        assert_eq!(good.result, Result3::Valid, "{id}");
    }
    let list = status_list_of("S-017");
    let text = String::from_utf8(list).expect("text");
    let parts: Vec<&str> = text.split('.').collect();
    let mut claims = status_claims_of(text.as_bytes());
    claims.as_object_mut().expect("claims").remove("sig_policy");
    let input = format!("{}.{}", parts[0], b64(&crate::bundle::canonical(&claims)));
    let signature = Signer::es256("status/es256").sign(input.as_bytes());
    let without = format!("{input}.{}", b64(&signature)).into_bytes();
    let report = verify_status("S-017", &without, |_| {});
    assert_eq!(report.result, Result3::Valid, "{:?}", report.checks);
    assert_eq!(
        warnings(&report),
        vec![("status_token", Code::StatusClassicalOnly)]
    );
}

#[test]
fn status_max_age_of_s_018_makes_the_list_stale_below_its_age_and_not_at_or_above_it() {
    let list = status_list_of("S-018");
    assert_eq!(list, status_list_of(STATUS_ID));
    let report = verify_status("S-018", &list, |_| {});
    assert_eq!(
        warnings(&report),
        vec![("status_freshness", Code::StatusStale)]
    );
    assert_eq!(report.result, Result3::Valid);
    assert!(report.status.is_some());
    for (limit, stale) in [
        (None, false),
        (Some(1_799), true),
        (Some(1_800), false),
        (Some(899), true),
    ] {
        let report = verify_status("S-018", &list, |options| options.status_max_age = limit);
        assert_eq!(warnings(&report).is_empty(), !stale, "{limit:?}");
    }
}

#[test]
fn an_expired_list_that_reads_invalid_fails_in_both_modes_and_one_that_reads_valid_is_read_only_in_historical_mode()
 {
    let invalid = status_list_of("S-019");
    assert_eq!(invalid, status_list_of("S-002"));
    let report = verify_status("S-019", &invalid, |_| {});
    failed_at(&report, "status", Code::StatusInvalid);
    assert!(warnings(&report).contains(&("status_freshness", Code::StatusStale)));
    let report = verify_status("S-019", &invalid, |options| options.historical = true);
    failed_at(&report, "status", Code::StatusInvalid);
    let good = status_list_of(STATUS_ID);
    let report = verify_status("S-019", &good, |_| {});
    assert_eq!(report.result, Result3::Valid, "{:?}", report.checks);
    assert!(
        report
            .status
            .as_ref()
            .is_some_and(|status| status.as_of.is_none())
    );
    let report = verify_status("S-022", &good, |options| options.historical = false);
    assert!(
        report
            .status
            .as_ref()
            .is_some_and(|status| status.as_of.is_none())
    );
    let report = verify_status("S-022", &good, |_| {});
    assert!(
        report
            .status
            .as_ref()
            .is_some_and(|status| status.as_of == Some(1_793_541_600))
    );
    assert_eq!(
        warnings(&report),
        vec![("status_freshness", Code::StatusStale)]
    );
    let says_expired = |now: u64| {
        let report = verify_status("S-022", &good, |options| options.now = now);
        report
            .checks
            .iter()
            .find(|check| check.id == "status_freshness")
            .is_some_and(|check| check.detail.contains("expired"))
    };
    assert!(!says_expired(1_793_628_000 + 300), "within the skew of exp");
    assert!(says_expired(1_793_628_000 + 301), "beyond the skew of exp");
}

#[test]
fn an_index_is_beyond_the_list_exactly_when_it_is_the_number_of_entries_or_more() {
    let good = status_list_of(STATUS_ID);
    assert_eq!(
        verify_status("S-020", &good, |_| {}).result,
        Result3::Valid,
        "the receipt is inside the list of S-001"
    );
    let short = verify_status("S-020", &status_list_of("S-020"), |_| {});
    failed_at(&short, "status_token", Code::StatusToken);
    for (bytes, inside) in [(46_158_usize, false), (46_159, true)] {
        let lst = b64(&miniz_oxide::deflate::compress_to_vec_zlib(
            &vec![0_u8; bytes],
            6,
        ));
        let token = resigned(&good, |claims| {
            claims["status_list"]["lst"] = lst.clone().into();
        });
        let report = verify_status("S-020", &token, |_| {});
        if inside {
            assert_eq!(
                report.result,
                Result3::Valid,
                "{bytes}: {:?}",
                report.checks
            );
        } else {
            failed_at(&report, "status_token", Code::StatusToken);
        }
    }
}

#[test]
fn a_list_is_older_than_the_receipt_only_beyond_the_skew_and_from_the_future_only_beyond_the_skew()
{
    let older = status_list_of("S-021");
    let report = verify_status("S-021", &older, |_| {});
    assert_eq!(report.result, Result3::Valid, "{:?}", report.checks);
    let status = report
        .status
        .as_ref()
        .expect("the receipt and the list it names");
    assert_eq!(status.state, glemo_verify_core::StatusState::Unknown);
    assert_eq!(status.as_of, None);
    let receipt_iat = IAT;
    for (iat, read) in [(receipt_iat - 301, false), (receipt_iat - 300, true)] {
        let token = resigned(&older, |claims| {
            claims["iat"] = iat.into();
            claims["exp"] = (iat + 86_400).into();
        });
        let report = verify_status("S-021", &token, |_| {});
        if read {
            failed_at(&report, "status", Code::StatusInvalid);
        } else {
            assert_eq!(report.result, Result3::Valid, "{iat}");
            assert!(
                report
                    .status
                    .as_ref()
                    .is_some_and(|status| status.as_of.is_none()),
                "{iat}"
            );
        }
    }
    let good = status_list_of(STATUS_ID);
    let now = status_options("S-023").now;
    for (iat, accepted) in [(now + 300, true), (now + 301, false)] {
        let token = resigned(&good, |claims| {
            claims["iat"] = iat.into();
            claims["exp"] = (iat + 86_400).into();
        });
        let report = verify_status("S-023", &token, |_| {});
        if accepted {
            assert_eq!(report.result, Result3::Valid, "{iat}: {:?}", report.checks);
        } else {
            failed_at(&report, "status_token", Code::StatusToken);
        }
    }
    failed_at(
        &verify_status("S-023", &good, |_| {}),
        "status_token",
        Code::StatusToken,
    );
}

#[test]
fn the_nearest_passing_input_of_s_024_to_s_026_is_s_001_and_each_fails_on_the_one_thing_it_names() {
    let good = status_list_of(STATUS_ID);
    for (id, needle) in [
        ("S-024", "status list issuer that covers the sub"),
        ("S-025", "not valid at the iat"),
        ("S-026", "algorithm of the key"),
    ] {
        let own = status_list_of(id);
        let report = verify_status(id, &good, |_| {});
        if id == "S-025" {
            assert_eq!(own, good, "the token is S-001's");
            failed_at(&report, "status_token", Code::StatusToken);
        } else {
            assert_eq!(
                report.result,
                Result3::Valid,
                "{id}: S-001's token under its bundle: {:?}",
                report.checks
            );
            failed_at(
                &verify_status(id, &own, |_| {}),
                "status_token",
                Code::StatusToken,
            );
        }
        let report = verify_status(id, &own, |_| {});
        assert!(detail_of_failure(&report).contains(needle), "{id}");
        assert!(report.status.is_none(), "{id}: no state is claimed");
    }
}
