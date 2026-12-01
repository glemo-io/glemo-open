//! The trust bundle of profile section 3.3.2: the JWS General envelope of `typ` `glemo-trust-bundle+jwt` and the model
//! of its payload, with every rule that can be decided without a key.
//!
//! The rules that need a key (the root signatures, the thumbprint of each `kid`, the chain of versions and the clock)
//! belong to `glemo-verify-core`.

extern crate alloc;

use alloc::string::String;
use alloc::vec::Vec;
use base64ct::{Base64UrlUnpadded, Encoding};
use glemo_formats::claims::{AttestorRole, Digest};
use glemo_formats::header::Alg;
use glemo_formats::trust_bundle::{
    BundleClaims, BundleEnvelope, BundleError, Extensible, MAX_BUNDLE_BYTES, MAX_LIFETIME, TYP,
};
use glemo_formats::{Code, jcs, json};
use proptest::prelude::*;
use serde_json::{Value, json};

const IAT: u64 = 1_795_000_000;

fn b64(bytes: &[u8]) -> String {
    Base64UrlUnpadded::encode_string(bytes)
}

fn byte(n: usize) -> u8 {
    u8::try_from(n).expect("a fixture byte")
}

fn h(n: usize) -> String {
    b64(&[byte(n); 32])
}

fn jwk(n: usize) -> Value {
    json!({"kty": "EC", "alg": "ES256", "crv": "P-256", "x": h(n), "y": h(n + 100)})
}

fn key(n: usize) -> Value {
    json!({
        "kid": h(n), "alg": "ES256", "jwk": jwk(n),
        "nbf": IAT - 86_400, "exp": IAT + 31_536_000, "revoked_at": null, "key_leaf_hash": h(n + 50)
    })
}

fn attestor(n: usize, role: &str, platform: &str) -> Value {
    let mut entry = key(n);
    entry["role"] = role.into();
    entry["operator"] = format!("operator-{n}").into();
    entry["tee"] = json!({"platform": platform, "measurement_hash": h(n + 70)});
    entry
}

fn payload() -> Value {
    json!({
        "profile": "glemo-trust-bundle/1.0",
        "version": 17,
        "iat": IAT,
        "exp": IAT + MAX_LIFETIME,
        "root_keys": [
            {"kid": h(1), "alg": "ES256", "jwk": jwk(1)},
            {"kid": h(2), "alg": "ML-DSA-65", "jwk": {"kty": "AKP", "alg": "ML-DSA-65", "pub": b64(&[2; 8])}}
        ],
        "issuers": [{"iss": "https://issuer.glemo.io", "keys": [key(3), key(4)]}],
        "logs": [{
            "log_id": "glemo-log-us-east-1-2026", "origin": "log.glemo.io/us-east-1",
            "keys": [key(5)], "max_merge_delay": 600, "checkpoint_interval": 60
        }],
        "witnesses": [
            {"id": "witness-bank-a", "keys": [key(6)]},
            {"id": "witness-auditor-b", "keys": [key(7)]},
            {"id": "witness-glemo-eu", "keys": [key(8)]}
        ],
        "witness_policy": {
            "threshold": 2,
            "of": ["witness-bank-a", "witness-auditor-b", "witness-glemo-eu"]
        },
        "attestors": [attestor(9, "K", "aws-nitro"), attestor(10, "T", "gcp-tdx")],
        "status_list_issuers": [{
            "iss": "https://status.glemo.io",
            "uri_prefix": "https://status.glemo.io/receipts/",
            "keys": [key(11)]
        }],
        "verifier_releases": [{
            "version": "0.1.0",
            "artifact_hashes": {"glemo_verify_wasm_bg.wasm": h(12), "RELEASE.json": h(13)},
            "keys": [key(14)]
        }],
        "deciders": [{"operator_id": "operator-bank-a", "keys": [key(15)]}]
    })
}

fn canonical(value: &Value) -> Vec<u8> {
    let parsed = json::parse(&serde_json::to_vec(value).expect("serializable"))
        .expect("the fixture is valid receipt JSON");
    jcs::to_vec(&parsed)
}

fn parse(value: &Value) -> Result<BundleClaims, BundleError> {
    BundleClaims::parse(&canonical(value))
}

fn with(mut value: Value, pointer: &str, new: Value) -> Value {
    let (parent, name) = pointer.rsplit_once('/').expect("a pointer with a parent");
    match value.pointer_mut(parent).expect("the parent exists") {
        Value::Object(members) => {
            members.insert(name.into(), new);
        }
        Value::Array(items) => {
            items[name.parse::<usize>().expect("an index")] = new;
        }
        _ => panic!("{pointer}: not a container"),
    }
    value
}

fn without(mut value: Value, pointer: &str) -> Value {
    let (parent, name) = pointer.rsplit_once('/').expect("a pointer with a parent");
    match value.pointer_mut(parent).expect("the parent exists") {
        Value::Object(members) => {
            members.remove(name).expect("the member exists");
        }
        Value::Array(items) => {
            items.remove(name.parse::<usize>().expect("an index"));
        }
        _ => panic!("{pointer}: not a container"),
    }
    value
}

fn rejection(value: &Value) -> (Code, String) {
    let error = parse(value).expect_err("the payload is rejected");
    (error.code, error.path)
}

fn schema(pointer: &str) -> (Code, String) {
    (Code::Schema, pointer.into())
}

#[test]
fn parses_every_member_of_section_3_3_2() {
    let bundle = parse(&payload()).expect("a complete payload");
    assert_eq!(bundle.profile_minor, 0);
    assert_eq!((bundle.version, bundle.iat), (17, IAT));
    assert_eq!(bundle.exp, IAT + MAX_LIFETIME);

    assert_eq!(bundle.root_keys.len(), 2);
    assert_eq!(bundle.root_keys[0].kid, h(1));
    assert_eq!(bundle.root_keys[0].alg, Alg::Es256);
    assert_eq!(bundle.root_keys[1].alg, Alg::MlDsa65);
    assert_eq!(bundle.root_keys[0].jwk, to_value(&jwk(1)));

    let issuer = &bundle.issuers[0];
    assert_eq!(issuer.iss, "https://issuer.glemo.io");
    assert_eq!(issuer.keys.len(), 2);
    let first = &issuer.keys[0];
    assert_eq!(
        (first.kid.as_str(), first.alg.clone()),
        (h(3).as_str(), Extensible::Known(Alg::Es256))
    );
    assert_eq!((first.nbf, first.exp), (IAT - 86_400, IAT + 31_536_000));
    assert_eq!(first.revoked_at, None);
    assert_eq!(
        first.key_leaf_hash,
        Some(Digest::from_base64url(&h(53)).expect("a value"))
    );

    let log = &bundle.logs[0];
    assert_eq!(log.log_id, "glemo-log-us-east-1-2026");
    assert_eq!(log.origin, "log.glemo.io/us-east-1");
    assert_eq!((log.max_merge_delay, log.checkpoint_interval), (600, 60));
    assert_eq!(log.keys.len(), 1);

    assert_eq!(bundle.witnesses.len(), 3);
    assert_eq!(bundle.witnesses[1].id, "witness-auditor-b");
    assert_eq!(bundle.witness_policy.threshold, 2);
    assert_eq!(bundle.witness_policy.of.len(), 3);

    assert_eq!(bundle.attestors.len(), 2);
    let k = &bundle.attestors[0];
    assert_eq!(
        (k.role.clone(), k.operator.as_str()),
        (Extensible::Known(AttestorRole::K), "operator-9")
    );
    assert_eq!(k.tee.platform, "aws-nitro");
    assert_eq!(
        k.tee.measurement_hash,
        Some(Digest::from_base64url(&h(79)).expect("a value"))
    );
    assert_eq!(k.key.kid, h(9));
    assert_eq!(bundle.attestors[1].role, Extensible::Known(AttestorRole::T));
    assert!(bundle.unknown.is_empty());

    let status = &bundle.status_list_issuers[0];
    assert_eq!(status.iss, "https://status.glemo.io");
    assert_eq!(status.uri_prefix, "https://status.glemo.io/receipts/");

    let release = &bundle.verifier_releases[0];
    assert_eq!(release.version, "0.1.0");
    assert_eq!(release.artifact_hashes.len(), 2);
    assert_eq!(
        release.artifact_hashes["RELEASE.json"],
        Digest::from_base64url(&h(13)).expect("a value")
    );
    assert_eq!(release.keys.len(), 1);

    let decider = &bundle.deciders[0];
    assert_eq!(decider.operator_id, "operator-bank-a");
    assert_eq!(decider.keys[0].kid, h(15));
}

fn to_value(value: &Value) -> json::Value {
    json::parse(&serde_json::to_vec(value).expect("serializable")).expect("valid receipt JSON")
}

#[test]
fn an_empty_list_is_a_list_and_the_release_keys_are_optional() {
    let value = with(payload(), "/issuers", json!([]));
    let value = with(value, "/logs", json!([]));
    let value = with(value, "/attestors", json!([]));
    let value = with(value, "/status_list_issuers", json!([]));
    let value = with(value, "/verifier_releases", json!([]));
    let value = with(value, "/deciders", json!([]));
    parse(&value).expect("empty lists are accepted");
    let value = without(payload(), "/verifier_releases/0/keys");
    let bundle = parse(&value).expect("a release without keys");
    assert!(bundle.verifier_releases[0].keys.is_empty());
}

#[test]
fn unknown_members_and_a_higher_minor_are_accepted() {
    let mut value = payload();
    value["profile"] = "glemo-trust-bundle/1.7".into();
    value["extension"] = json!({"anything": [1, 2, 3]});
    value["issuers"][0]["note"] = "ignored".into();
    let bundle = parse(&value).expect("members of a later minor are ignored");
    assert_eq!(bundle.profile_minor, 7);
    assert_eq!(bundle.unknown.len(), 1);
    assert_eq!(
        bundle.unknown["extension"],
        to_value(&json!({"anything": [1, 2, 3]}))
    );
}

#[test]
fn a_later_minor_may_add_algorithms_and_attestor_roles_that_are_kept_and_ignored() {
    let later = |value: Value| with(value, "/profile", "glemo-trust-bundle/1.1".into());
    let value = later(with(payload(), "/issuers/0/keys/0/alg", "ML-DSA-87".into()));
    let bundle = parse(&value).expect("an algorithm of a later minor");
    assert_eq!(
        bundle.issuers[0].keys[0].alg,
        Extensible::Other("ML-DSA-87".into())
    );
    assert_eq!(bundle.issuers[0].keys[1].alg, Extensible::Known(Alg::Es256));

    let value = later(with(payload(), "/attestors/0/role", "enclave-proxy".into()));
    let bundle = parse(&value).expect("a role of a later minor");
    assert_eq!(
        bundle.attestors[0].role,
        Extensible::Other("enclave-proxy".into())
    );

    for pointer in ["/issuers/0/keys/0/alg", "/witnesses/0/keys/0/alg"] {
        assert_eq!(
            rejection(&with(payload(), pointer, "ML-DSA-87".into())),
            (Code::AlgNotAllowed, pointer.into()),
            "{pointer} in minor 0"
        );
    }
    assert_eq!(
        rejection(&with(
            payload(),
            "/attestors/0/role",
            "enclave-proxy".into()
        )),
        (Code::EnumUnknown, "/attestors/0/role".into())
    );
    assert_eq!(
        rejection(&later(with(payload(), "/issuers/0/keys/0/alg", 7.into()))),
        schema("/issuers/0/keys/0/alg")
    );
    assert_eq!(
        rejection(&later(with(payload(), "/attestors/0/role", 7.into()))),
        schema("/attestors/0/role")
    );
}

#[test]
fn eddsa_is_a_known_algorithm_for_every_key_but_a_root_key() {
    let value = with(payload(), "/issuers/0/keys/0/alg", "EdDSA".into());
    let bundle = parse(&value).expect("an EdDSA key is kept");
    assert_eq!(bundle.issuers[0].keys[0].alg, Extensible::Known(Alg::EdDsa));
    for pointer in ["/root_keys/0/alg", "/root_keys/1/alg"] {
        assert_eq!(
            rejection(&with(payload(), pointer, "EdDSA".into())),
            (Code::AlgNotAllowed, pointer.into()),
            "{pointer}"
        );
    }
    let value = later_minor(with(payload(), "/root_keys/0/alg", "ML-DSA-87".into()));
    assert_eq!(
        rejection(&value),
        (Code::AlgNotAllowed, "/root_keys/0/alg".into())
    );
}

fn later_minor(value: Value) -> Value {
    with(value, "/profile", "glemo-trust-bundle/1.3".into())
}

#[test]
fn a_payload_that_is_not_canonical_is_e_canon() {
    let value = payload();
    let canonical_text = String::from_utf8(canonical(&value)).expect("UTF-8");
    let reordered =
        canonical_text
            .replacen("\"version\":17,", "", 1)
            .replacen('{', "{\"version\":17,", 1);
    let spaced = serde_json::to_vec_pretty(&value).expect("serializable");
    let padded = canonical_text.replacen("\"exp\":", " \"exp\":", 1);
    let escaped = canonical_text.replacen("glemo-trust-bundle", "glemo\\u002dtrust-bundle", 1);
    for (name, bytes) in [
        ("members out of order", reordered.into_bytes()),
        ("whitespace", spaced),
        ("a space before a member", padded.into_bytes()),
        ("an escaped character", escaped.into_bytes()),
    ] {
        let error = BundleClaims::parse(&bytes).expect_err(name);
        assert_eq!(error.code, Code::Canon, "{name}");
    }
}

#[test]
fn text_that_is_not_json_is_e_parse_and_a_float_is_e_canon() {
    for (bytes, code) in [
        (&b""[..], Code::Parse),
        (b"{", Code::Parse),
        (b"\xff", Code::Parse),
        (br#"{"a":1,"a":2}"#, Code::Parse),
        (br#"{"version":1.5}"#, Code::Canon),
        (br#"{"version":9007199254740992}"#, Code::Canon),
    ] {
        let error = BundleClaims::parse(bytes).expect_err("rejected");
        assert_eq!(error.code, code, "{bytes:?}");
    }
    for bytes in [&b"[]"[..], b"null", b"7", br#""text""#] {
        let error = BundleClaims::parse(bytes).expect_err("not an object");
        assert_eq!((error.code, error.path.as_str()), (Code::Schema, ""));
    }
}

#[test]
fn the_profile_names_a_trust_bundle_of_major_version_1() {
    for (profile, minor) in [
        ("glemo-trust-bundle/1.0", 0),
        ("glemo-trust-bundle/1.12", 12),
    ] {
        let bundle = parse(&with(payload(), "/profile", profile.into())).expect(profile);
        assert_eq!(bundle.profile_minor, minor);
    }
    for profile in [
        "glemo-trust-bundle/2.0",
        "glemo-trust-bundle/0.9",
        "glemo-trust-bundle/1",
        "glemo-trust-bundle/1.",
        "glemo-trust-bundle/01.0",
        "glemo-trust-bundle/1.00",
        "glemo-trust-bundle/1.0.1",
        "glemo-receipt/1.0",
        "glemo-checkpoint/1.0",
        "",
    ] {
        let value = with(payload(), "/profile", profile.into());
        assert_eq!(
            rejection(&value),
            (Code::ProfileUnsupported, "/profile".into()),
            "{profile}"
        );
    }
    assert_eq!(
        rejection(&with(payload(), "/profile", 1.into())),
        schema("/profile")
    );
    assert_eq!(
        rejection(&without(payload(), "/profile")),
        schema("/profile")
    );
}

#[test]
fn a_major_other_than_1_is_reported_before_any_other_violation() {
    let value = with(payload(), "/profile", "glemo-trust-bundle/2.0".into());
    let value = without(value, "/root_keys");
    assert_eq!(rejection(&value).0, Code::ProfileUnsupported);
}

#[test]
fn exp_at_most_90_days_after_iat() {
    assert_eq!(MAX_LIFETIME, 90 * 24 * 60 * 60);
    parse(&with(payload(), "/exp", (IAT + MAX_LIFETIME).into())).expect("exactly 90 days");
    parse(&with(payload(), "/exp", (IAT + 1).into())).expect("one second");
    for exp in [IAT + MAX_LIFETIME + 1, IAT + 365 * 86_400, IAT, IAT - 1, 0] {
        assert_eq!(
            rejection(&with(payload(), "/exp", exp.into())),
            schema("/exp"),
            "{exp}"
        );
    }
}

#[test]
fn version_iat_and_exp_are_required_non_negative_integers() {
    for member in ["version", "iat", "exp"] {
        let pointer = format!("/{member}");
        assert_eq!(rejection(&without(payload(), &pointer)), schema(&pointer));
        for bad in [json!(-1), json!("17"), json!(null), json!(true), json!([1])] {
            assert_eq!(
                rejection(&with(payload(), &pointer, bad.clone())),
                schema(&pointer),
                "{member} {bad}"
            );
        }
    }
    parse(&with(payload(), "/version", 0.into())).expect("version 0");
    parse(&with(
        payload(),
        "/version",
        9_007_199_254_740_991_u64.into(),
    ))
    .expect("2^53 - 1");
}

#[test]
fn deciders_are_optional_and_absent_means_none() {
    let bundle = parse(&without(payload(), "/deciders")).expect("a bundle without deciders");
    assert!(bundle.deciders.is_empty());
    assert_eq!(
        rejection(&with(payload(), "/deciders", json!(7))),
        schema("/deciders")
    );
    assert_eq!(
        rejection(&with(payload(), "/deciders", json!({}))),
        schema("/deciders")
    );
}

#[test]
fn every_member_of_the_payload_is_required() {
    for member in [
        "root_keys",
        "issuers",
        "logs",
        "witnesses",
        "witness_policy",
        "attestors",
        "status_list_issuers",
        "verifier_releases",
    ] {
        let pointer = format!("/{member}");
        assert_eq!(rejection(&without(payload(), &pointer)), schema(&pointer));
        assert_eq!(
            rejection(&with(payload(), &pointer, json!(7))),
            schema(&pointer)
        );
    }
}

#[test]
fn root_keys_need_one_key_of_each_required_algorithm() {
    let es256_only = json!([payload()["root_keys"][0].clone()]);
    let ml_dsa_only = json!([payload()["root_keys"][1].clone()]);
    for (name, keys) in [
        ("empty", json!([])),
        ("no ML-DSA-65", es256_only),
        ("no ES256", ml_dsa_only),
    ] {
        assert_eq!(
            rejection(&with(payload(), "/root_keys", keys)),
            schema("/root_keys"),
            "{name}"
        );
    }
    let mut more = payload()["root_keys"].clone();
    more.as_array_mut().expect("a value").push(key(20));
    parse(&with(payload(), "/root_keys", more)).expect("a rotation set may hold more keys");
}

#[test]
fn a_root_key_is_exactly_kid_alg_and_jwk() {
    for member in ["kid", "alg", "jwk"] {
        let pointer = format!("/root_keys/0/{member}");
        assert_eq!(rejection(&without(payload(), &pointer)), schema(&pointer));
    }
    for (pointer, bad) in [
        ("/root_keys/0/kid", json!(7)),
        ("/root_keys/0/kid", json!("not-32-bytes")),
        ("/root_keys/0/kid", json!(format!("{}=", h(1)))),
        ("/root_keys/0/jwk", json!("text")),
        ("/root_keys/0/jwk", json!([])),
    ] {
        assert_eq!(
            rejection(&with(payload(), pointer, bad.clone())),
            schema(pointer),
            "{pointer} {bad}"
        );
    }
    assert_eq!(
        rejection(&with(payload(), "/root_keys/0/alg", "ES384".into())),
        (Code::AlgNotAllowed, "/root_keys/0/alg".into())
    );
    assert_eq!(
        rejection(&with(payload(), "/root_keys/0/alg", "none".into())),
        (Code::AlgNotAllowed, "/root_keys/0/alg".into())
    );
    assert_eq!(
        rejection(&with(payload(), "/root_keys/0/alg", 1.into())),
        schema("/root_keys/0/alg")
    );
}

#[test]
fn a_timed_key_needs_nbf_and_exp_and_a_leaf_hash_for_an_issuer() {
    let keys = [
        "/issuers/0/keys/0",
        "/logs/0/keys/0",
        "/witnesses/0/keys/0",
        "/attestors/0",
        "/status_list_issuers/0/keys/0",
        "/verifier_releases/0/keys/0",
        "/deciders/0/keys/0",
    ];
    for base in keys {
        for member in ["kid", "alg", "jwk", "nbf", "exp"] {
            let pointer = format!("{base}/{member}");
            assert_eq!(rejection(&without(payload(), &pointer)), schema(&pointer));
        }
        for member in ["nbf", "exp"] {
            let pointer = format!("{base}/{member}");
            for bad in [json!(-1), json!("1"), json!(null)] {
                assert_eq!(rejection(&with(payload(), &pointer, bad)), schema(&pointer));
            }
        }
        let pointer = format!("{base}/revoked_at");
        parse(&without(payload(), &pointer)).expect("revoked_at may be absent");
        parse(&with(payload(), &pointer, 1_794_000_000.into())).expect("a revocation time");
        assert_eq!(
            rejection(&with(payload(), &pointer, "later".into())),
            schema(&pointer)
        );
        let pointer = format!("{base}/nbf");
        let later = IAT + 31_536_001;
        assert_eq!(
            rejection(&with(payload(), &pointer, later.into())),
            schema(&format!("{base}/exp"))
        );
    }
    let leaf = "/issuers/0/keys/0/key_leaf_hash";
    assert_eq!(rejection(&without(payload(), leaf)), schema(leaf));
    for bad in [json!(7), json!("short"), json!(null)] {
        assert_eq!(rejection(&with(payload(), leaf, bad)), schema(leaf));
    }
    for base in &keys[1..] {
        let pointer = format!("{base}/key_leaf_hash");
        parse(&without(payload(), &pointer)).expect("optional outside issuers");
        assert_eq!(
            rejection(&with(payload(), &pointer, "short".into())),
            schema(&pointer)
        );
    }
}

#[test]
fn a_kid_is_unique_in_the_whole_bundle() {
    let issuer_keys = |second: Value| json!([key(3), second]);
    let duplicate = with(payload(), "/issuers/0/keys", issuer_keys(key(3)));
    assert_eq!(rejection(&duplicate), schema("/issuers/0/keys/1/kid"));

    let mut roots = payload()["root_keys"].clone();
    let first = roots[0].clone();
    roots.as_array_mut().expect("a value").push(first);
    assert_eq!(
        rejection(&with(payload(), "/root_keys", roots)),
        schema("/root_keys/2/kid")
    );

    let twin_witness = with(payload(), "/witnesses/1/keys/0", key(6));
    assert_eq!(rejection(&twin_witness), schema("/witnesses/1/keys/0/kid"));
    let mut issuers = payload()["issuers"].clone();
    let mut second = issuers[0].clone();
    second["iss"] = "https://tenant.glemo.io".into();
    issuers.as_array_mut().expect("a value").push(second);
    assert_eq!(
        rejection(&with(payload(), "/issuers", issuers)),
        schema("/issuers/1/keys/0/kid")
    );
    let twin_log_key = with(payload(), "/logs/0/keys", json!([key(5), key(5)]));
    assert_eq!(rejection(&twin_log_key), schema("/logs/0/keys/1/kid"));

    let mixed = [
        ("a root key as an issuer key", "/issuers/0/keys/0", key(1)),
        (
            "an issuer key as a witness key",
            "/witnesses/0/keys/0",
            key(3),
        ),
        ("a log key as a witness key", "/witnesses/0/keys/0", key(5)),
        (
            "an attestor key as a decider key",
            "/deciders/0/keys/0",
            key(9),
        ),
    ];
    for (name, pointer, entry) in mixed {
        assert_eq!(
            rejection(&with(payload(), pointer, entry)),
            schema(&format!("{pointer}/kid")),
            "{name}"
        );
    }
    let attestors = with(payload(), "/attestors/1", attestor(9, "T", "gcp-tdx"));
    assert_eq!(rejection(&attestors), schema("/attestors/1/kid"));
}

#[test]
fn the_key_that_signs_checkpoints_may_also_sign_status_lists() {
    let shared = with(payload(), "/status_list_issuers/0/keys/0", key(5));
    let bundle = parse(&shared).expect("the log key as a status list key, entry for entry");
    assert_eq!(
        bundle.logs[0].keys[0],
        bundle.status_list_issuers[0].keys[0]
    );

    let mut other_jwk = key(5);
    other_jwk["jwk"]["x"] = h(77).into();
    let mut other_alg = key(5);
    other_alg["alg"] = "ML-DSA-65".into();
    let mut other_validity = key(5);
    other_validity["exp"] = (IAT + 31_536_001).into();
    let mut revoked = key(5);
    revoked["revoked_at"] = (IAT - 10).into();
    for (name, entry) in [
        ("another jwk", other_jwk),
        ("another alg", other_alg),
        ("another validity", other_validity),
        ("a revocation only on one side", revoked),
    ] {
        let value = with(payload(), "/status_list_issuers/0/keys/0", entry);
        assert_eq!(
            rejection(&value),
            schema("/status_list_issuers/0/keys/0/kid"),
            "{name}"
        );
    }

    let two_status = with(
        payload(),
        "/status_list_issuers/0/keys",
        json!([key(5), key(5)]),
    );
    assert_eq!(
        rejection(&two_status),
        schema("/status_list_issuers/0/keys/1/kid"),
        "once under a log and once under a status list issuer"
    );
    let mut second_issuer = payload()["status_list_issuers"][0].clone();
    second_issuer["iss"] = "https://status2.glemo.io".into();
    second_issuer["uri_prefix"] = "https://status2.glemo.io/receipts/".into();
    second_issuer["keys"] = json!([key(5)]);
    let mut issuers = payload()["status_list_issuers"].clone();
    issuers.as_array_mut().expect("a value").push(second_issuer);
    let third = with(
        with(payload(), "/status_list_issuers", issuers),
        "/status_list_issuers/0/keys/0",
        key(5),
    );
    assert_eq!(
        rejection(&third),
        schema("/status_list_issuers/1/keys/0/kid")
    );

    let mut logs = payload()["logs"].clone();
    let mut second_log = logs[0].clone();
    second_log["log_id"] = "glemo-log-eu".into();
    logs.as_array_mut().expect("a value").push(second_log);
    assert_eq!(
        rejection(&with(payload(), "/logs", logs)),
        schema("/logs/1/keys/0/kid"),
        "a log key under two logs"
    );

    let as_witness = with(
        with(payload(), "/status_list_issuers/0/keys/0", key(5)),
        "/witnesses/0/keys/0",
        key(5),
    );
    assert_eq!(
        rejection(&as_witness),
        schema("/witnesses/0/keys/0/kid"),
        "a log key is never a witness key"
    );
    let as_issuer = with(
        with(payload(), "/status_list_issuers/0/keys/0", key(5)),
        "/issuers/0/keys/0",
        key(5),
    );
    assert_eq!(rejection(&as_issuer), schema("/logs/0/keys/0/kid"));
}

#[test]
fn names_are_unique_within_their_list() {
    let twin_issuer = with(
        payload(),
        "/issuers",
        json!([payload()["issuers"][0], payload()["issuers"][0]]),
    );
    assert_eq!(rejection(&twin_issuer), schema("/issuers/1/iss"));
    let twin_log = with(
        payload(),
        "/logs",
        json!([payload()["logs"][0], payload()["logs"][0]]),
    );
    assert_eq!(rejection(&twin_log), schema("/logs/1/log_id"));
    let witness = with(payload(), "/witnesses/1/id", "witness-bank-a".into());
    assert_eq!(rejection(&witness), schema("/witnesses/1/id"));
    let status = payload()["status_list_issuers"][0].clone();
    let twin_status = with(
        payload(),
        "/status_list_issuers",
        json!([status.clone(), status]),
    );
    assert_eq!(
        rejection(&twin_status),
        schema("/status_list_issuers/1/iss")
    );
    let release = payload()["verifier_releases"][0].clone();
    let twin_release = with(
        payload(),
        "/verifier_releases",
        json!([release.clone(), release]),
    );
    assert_eq!(
        rejection(&twin_release),
        schema("/verifier_releases/1/version")
    );
    let decider = payload()["deciders"][0].clone();
    let twin_decider = with(payload(), "/deciders", json!([decider.clone(), decider]));
    assert_eq!(rejection(&twin_decider), schema("/deciders/1/operator_id"));
}

#[test]
fn an_issuer_is_an_https_url_without_path_slash_query_or_fragment() {
    for iss in [
        "https://issuer.glemo.io",
        "https://issuer.glemo.io/tenant/a",
    ] {
        parse(&with(payload(), "/issuers/0/iss", iss.into())).expect(iss);
    }
    for iss in [
        "http://issuer.glemo.io",
        "https://issuer.glemo.io/",
        "https://issuer.glemo.io?x=1",
        "https://issuer.glemo.io#top",
        "issuer.glemo.io",
        "",
    ] {
        assert_eq!(
            rejection(&with(payload(), "/issuers/0/iss", iss.into())),
            schema("/issuers/0/iss"),
            "{iss}"
        );
    }
    assert_eq!(
        rejection(&with(
            payload(),
            "/status_list_issuers/0/iss",
            "http://x.test".into()
        )),
        schema("/status_list_issuers/0/iss")
    );
    assert_eq!(
        rejection(&with(
            payload(),
            "/status_list_issuers/0/uri_prefix",
            "ftp://status.glemo.io/".into()
        )),
        schema("/status_list_issuers/0/uri_prefix")
    );
}

#[test]
fn a_log_names_itself_and_its_cadence() {
    for member in [
        "log_id",
        "origin",
        "keys",
        "max_merge_delay",
        "checkpoint_interval",
    ] {
        let pointer = format!("/logs/0/{member}");
        assert_eq!(rejection(&without(payload(), &pointer)), schema(&pointer));
    }
    for member in ["max_merge_delay", "checkpoint_interval"] {
        let pointer = format!("/logs/0/{member}");
        for bad in [json!(0), json!(-5), json!("600")] {
            assert_eq!(rejection(&with(payload(), &pointer, bad)), schema(&pointer));
        }
    }
    for member in ["log_id", "origin"] {
        let pointer = format!("/logs/0/{member}");
        for bad in [json!(""), json!(5), json!("a\nb")] {
            assert_eq!(rejection(&with(payload(), &pointer, bad)), schema(&pointer));
        }
    }
}

#[test]
fn the_witness_policy_is_a_satisfiable_threshold_of_listed_witnesses() {
    let of = |names: &[&str]| json!(names);
    parse(&with(payload(), "/witness_policy/threshold", 1.into())).expect("1 of 3");
    parse(&with(payload(), "/witness_policy/threshold", 3.into())).expect("3 of 3");
    for threshold in [json!(0), json!(4), json!(-1), json!("2"), json!(null)] {
        assert_eq!(
            rejection(&with(
                payload(),
                "/witness_policy/threshold",
                threshold.clone()
            )),
            schema("/witness_policy/threshold"),
            "{threshold}"
        );
    }
    let unknown = with(
        payload(),
        "/witness_policy/of",
        of(&["witness-bank-a", "stranger"]),
    );
    assert_eq!(rejection(&unknown), schema("/witness_policy/of/1"));
    let repeated = with(
        payload(),
        "/witness_policy/of",
        of(&["witness-bank-a", "witness-bank-a", "witness-glemo-eu"]),
    );
    assert_eq!(rejection(&repeated), schema("/witness_policy/of/1"));
    let empty = with(payload(), "/witness_policy/of", of(&[]));
    assert_eq!(rejection(&empty), schema("/witness_policy/threshold"));
    let two_of_two = with(
        payload(),
        "/witness_policy/of",
        of(&["witness-bank-a", "witness-glemo-eu"]),
    );
    parse(&two_of_two).expect("a policy may name a subset of the witnesses");
    for member in ["threshold", "of"] {
        let pointer = format!("/witness_policy/{member}");
        assert_eq!(rejection(&without(payload(), &pointer)), schema(&pointer));
    }
}

#[test]
fn an_attestor_declares_its_role_operator_and_measurements() {
    for member in ["role", "operator", "tee"] {
        let pointer = format!("/attestors/0/{member}");
        assert_eq!(rejection(&without(payload(), &pointer)), schema(&pointer));
    }
    for role in ["K", "T", "proxy", "fetcher", "dkim-verifier"] {
        parse(&with(payload(), "/attestors/0/role", role.into())).expect(role);
    }
    assert_eq!(
        rejection(&with(payload(), "/attestors/0/role", "X".into())),
        (Code::EnumUnknown, "/attestors/0/role".into())
    );
    assert_eq!(
        rejection(&with(payload(), "/attestors/0/role", 1.into())),
        schema("/attestors/0/role")
    );
    for member in ["platform", "measurement_hash"] {
        let pointer = format!("/attestors/0/tee/{member}");
        assert_eq!(rejection(&without(payload(), &pointer)), schema(&pointer));
    }
    let proxy = with(payload(), "/attestors/0/tee/platform", "none".into());
    let proxy = without(proxy, "/attestors/0/tee/measurement_hash");
    let bundle = parse(&proxy).expect("no measurements without a TEE");
    assert_eq!(bundle.attestors[0].tee.measurement_hash, None);
    let bad = with(
        payload(),
        "/attestors/0/tee/measurement_hash",
        "short".into(),
    );
    assert_eq!(rejection(&bad), schema("/attestors/0/tee/measurement_hash"));
    let empty = with(payload(), "/attestors/0/operator", "".into());
    assert_eq!(rejection(&empty), schema("/attestors/0/operator"));
}

#[test]
fn a_verifier_release_lists_hashes_of_its_artifacts() {
    for member in ["version", "artifact_hashes"] {
        let pointer = format!("/verifier_releases/0/{member}");
        assert_eq!(rejection(&without(payload(), &pointer)), schema(&pointer));
    }
    let hashes = "/verifier_releases/0/artifact_hashes";
    for (bad, path) in [
        (json!({}), hashes.to_owned()),
        (json!([]), hashes.to_owned()),
        (json!({"": h(1)}), hashes.to_owned()),
        (json!({"a": 7}), format!("{hashes}/a")),
        (json!({"a": "short"}), format!("{hashes}/a")),
    ] {
        assert_eq!(
            rejection(&with(payload(), hashes, bad.clone())),
            schema(&path),
            "{bad}"
        );
    }
    assert_eq!(
        rejection(&with(payload(), "/verifier_releases/0/version", "".into())),
        schema("/verifier_releases/0/version")
    );
}

#[test]
fn a_decider_is_an_operator_with_keys() {
    for member in ["operator_id", "keys"] {
        let pointer = format!("/deciders/0/{member}");
        assert_eq!(rejection(&without(payload(), &pointer)), schema(&pointer));
    }
    let empty = with(payload(), "/deciders/0/keys", json!([]));
    parse(&empty).expect("an operator without keys");
    assert_eq!(
        rejection(&with(payload(), "/deciders/0/operator_id", "".into())),
        schema("/deciders/0/operator_id")
    );
}

#[test]
fn a_structural_violation_reports_the_first_member_in_reading_order() {
    let value = with(payload(), "/exp", 0.into());
    let value = without(value, "/deciders");
    assert_eq!(rejection(&value), schema("/exp"));
}

fn envelope_bytes(typ: &str, algs: &[&str], payload: &[u8]) -> Vec<u8> {
    let signatures: Vec<Value> = algs
        .iter()
        .map(|alg| {
            let protected = json!({"alg": alg, "kid": h(1), "typ": typ});
            json!({
                "protected": b64(&serde_json::to_vec(&protected).expect("serializable")),
                "signature": b64(&[0xAA; 64])
            })
        })
        .collect();
    serde_json::to_vec(&json!({"payload": b64(payload), "signatures": signatures}))
        .expect("serializable")
}

fn valid_envelope() -> Vec<u8> {
    envelope_bytes(TYP, &["ES256", "ML-DSA-65"], b"{}")
}

fn envelope_error(bytes: &[u8]) -> Code {
    BundleEnvelope::parse(bytes).expect_err("rejected").code
}

#[test]
fn the_envelope_is_a_jws_general_object_of_typ_glemo_trust_bundle() {
    assert_eq!(TYP, "glemo-trust-bundle+jwt");
    let envelope = BundleEnvelope::parse(&valid_envelope()).expect("a well-formed envelope");
    assert_eq!(envelope.payload(), b"{}");
    assert_eq!(envelope.payload_b64(), b64(b"{}"));
    let signatures = envelope.signatures();
    assert_eq!(signatures.len(), 2);
    assert_eq!(
        (signatures[0].alg(), signatures[0].kid()),
        (Alg::Es256, h(1).as_str())
    );
    assert_eq!(signatures[1].alg(), Alg::MlDsa65);
    assert_eq!(signatures[0].signature(), [0xAA; 64]);
    let input = envelope.signing_input(1).expect("a signature");
    let expected = format!("{}.{}", signatures[1].protected_b64(), b64(b"{}"));
    assert_eq!(input, expected.as_bytes());
    assert_eq!(envelope.signing_input(2), None);
}

#[test]
fn a_receipt_or_any_other_typ_is_e_typ() {
    for typ in [
        "glemo-receipt+jwt",
        "glemo-checkpoint+jwt",
        "statuslist+jwt",
        "glemo-trust-bundle",
        "GLEMO-TRUST-BUNDLE+JWT",
        "",
    ] {
        let bytes = envelope_bytes(typ, &["ES256", "ML-DSA-65"], b"{}");
        assert_eq!(envelope_error(&bytes), Code::Typ, "{typ}");
    }
    let second = envelope_bytes(TYP, &["ES256", "ML-DSA-65"], b"{}");
    let mut value: Value = serde_json::from_slice(&second).expect("a value");
    let wrong = json!({"alg": "ES256", "kid": h(1), "typ": "glemo-receipt+jwt"});
    value["signatures"][1]["protected"] = b64(&serde_json::to_vec(&wrong).expect("a value")).into();
    assert_eq!(
        envelope_error(&serde_json::to_vec(&value).expect("a value")),
        Code::Typ
    );
}

#[test]
fn the_header_algorithm_comes_from_the_closed_list() {
    for alg in ["ES256", "ML-DSA-65", "EdDSA"] {
        BundleEnvelope::parse(&envelope_bytes(TYP, &[alg], b"{}")).expect(alg);
    }
    for alg in [
        "ES384",
        "ES512",
        "RS256",
        "PS256",
        "HS256",
        "none",
        "ML-DSA-65-ES256",
        "es256",
    ] {
        let bytes = envelope_bytes(TYP, &["ES256", alg], b"{}");
        assert_eq!(envelope_error(&bytes), Code::AlgNotAllowed, "{alg}");
    }
}

fn with_protected(members: &str) -> Vec<u8> {
    let protected = format!(
        r#"{{"alg":"ES256","kid":"{}","typ":"{TYP}"{members}}}"#,
        h(1)
    );
    let value = json!({
        "payload": b64(b"{}"),
        "signatures": [{"protected": b64(protected.as_bytes()), "signature": b64(&[1; 64])}]
    });
    serde_json::to_vec(&value).expect("a value")
}

#[test]
fn x5c_jku_jwk_and_crit_are_rejected_in_the_protected_header() {
    for name in ["x5c", "jku", "jwk"] {
        let bytes = with_protected(&format!(r#","{name}":"x""#));
        assert_eq!(envelope_error(&bytes), Code::HeaderForbidden, "{name}");
    }
    for crit in [r#","crit":["exp"]"#, r#","crit":[]"#, r#","crit":"exp""#] {
        assert_eq!(
            envelope_error(&with_protected(crit)),
            Code::CritUnsupported,
            "{crit}"
        );
    }
    let bytes = with_protected(r#","cty":"anything","extra":1"#);
    BundleEnvelope::parse(&bytes).expect("members the profile does not define are ignored");
}

#[test]
fn the_unprotected_header_is_checked_for_every_signature() {
    let mut value: Value = serde_json::from_slice(&valid_envelope()).expect("a value");
    for (header, code) in [
        (json!({"jwk": {}}), Code::HeaderForbidden),
        (json!({"x5c": []}), Code::HeaderForbidden),
        (json!({"crit": ["b64"]}), Code::CritUnsupported),
        (json!({"kid": "other"}), Code::Parse),
    ] {
        for index in [0, 1] {
            value["signatures"][index]["header"] = header.clone();
            assert_eq!(
                envelope_error(&serde_json::to_vec(&value).expect("a value")),
                code,
                "{header}"
            );
            value["signatures"][index]
                .as_object_mut()
                .expect("a value")
                .remove("header");
        }
    }
    value["signatures"][1]["header"] = json!({"note": "ignored"});
    BundleEnvelope::parse(&serde_json::to_vec(&value).expect("a value")).expect("an inert member");
    value["signatures"][1]["header"] = json!("text");
    assert_eq!(
        envelope_error(&serde_json::to_vec(&value).expect("a value")),
        Code::Parse
    );
}

#[test]
fn a_malformed_envelope_is_e_parse() {
    let good: Value = serde_json::from_slice(&valid_envelope()).expect("a value");
    let mut cases: Vec<(&str, Value)> = Vec::new();
    for member in ["payload", "signatures"] {
        let mut value = good.clone();
        value.as_object_mut().expect("a value").remove(member);
        cases.push((member, value));
    }
    let mut value = good.clone();
    value["signatures"] = json!([]);
    cases.push(("no signatures", value));
    let mut value = good.clone();
    value["signatures"] = json!({});
    cases.push(("signatures is an object", value));
    let mut value = good.clone();
    value["payload"] = "a=".into();
    cases.push(("padded payload", value));
    let mut value = good.clone();
    value["payload"] = 7.into();
    cases.push(("payload is a number", value));
    for member in ["protected", "signature"] {
        let mut value = good.clone();
        value["signatures"][1]
            .as_object_mut()
            .expect("a value")
            .remove(member);
        cases.push((member, value));
        let mut value = good.clone();
        value["signatures"][1][member] = "not base64!".into();
        cases.push((member, value));
    }
    let mut value = good.clone();
    value["signatures"][0] = "text".into();
    cases.push(("signature entry is a string", value));
    for (name, value) in cases {
        let code = envelope_error(&serde_json::to_vec(&value).expect("a value"));
        assert_eq!(code, Code::Parse, "{name}");
    }
    for bytes in [&b""[..], b"[]", b"null", b"{", b"\xff\xfe"] {
        assert_eq!(envelope_error(bytes), Code::Parse, "{bytes:?}");
    }
}

#[test]
fn the_envelope_limit_is_1_mib_and_is_checked_first() {
    assert_eq!(MAX_BUNDLE_BYTES, 1024 * 1024);
    let at_limit = {
        let mut bytes = valid_envelope();
        bytes.resize(MAX_BUNDLE_BYTES, b' ');
        bytes
    };
    BundleEnvelope::parse(&at_limit).expect("trailing whitespace within the limit");
    let mut over = at_limit;
    over.push(b' ');
    assert_eq!(envelope_error(&over), Code::Size);
    assert_eq!(
        envelope_error(&vec![0xFF; MAX_BUNDLE_BYTES + 1]),
        Code::Size
    );
}

#[test]
fn bundle_errors_display_their_code_path_and_rule() {
    let error = parse(&with(payload(), "/exp", 0.into())).expect_err("rejected");
    let text = error.to_string();
    assert!(text.contains("E_SCHEMA"), "{text}");
    assert!(text.contains("/exp"), "{text}");
    let _: &dyn core::error::Error = &error;
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(512))]

    #[test]
    fn arbitrary_bytes_never_panic(bytes in proptest::collection::vec(any::<u8>(), 0..2048)) {
        let _ = BundleEnvelope::parse(&bytes);
        let _ = BundleClaims::parse(&bytes);
    }

    #[test]
    fn a_mutated_payload_never_panics(index in 0usize..8192, replacement in any::<u8>()) {
        let mut bytes = canonical(&payload());
        let index = index.min(bytes.len() - 1);
        bytes[index] = replacement;
        let _ = BundleClaims::parse(&bytes);
    }
}

fn cosigner_entry() -> Value {
    json!({"id": "cosigner-bank-a", "role": "bank", "keys": [key(16)]})
}

#[test]
fn cosigners_are_an_optional_registry_of_keys_by_role() {
    let bundle = parse(&payload()).expect("a bundle without cosigners");
    assert!(bundle.cosigners.is_empty());
    assert!(!bundle.unknown.contains_key("cosigners"));
    let bundle = parse(&with(payload(), "/cosigners", json!([cosigner_entry()])))
        .expect("a bundle with a cosigner");
    assert_eq!(bundle.cosigners.len(), 1);
    assert_eq!(bundle.cosigners[0].id, "cosigner-bank-a");
    assert_eq!(bundle.cosigners[0].keys.len(), 1);
    assert!(
        !bundle.unknown.contains_key("cosigners"),
        "cosigners is a member of the profile and not an unknown one"
    );
    assert_eq!(
        rejection(&with(payload(), "/cosigners", json!(7))),
        schema("/cosigners")
    );
    let twin = with(
        payload(),
        "/cosigners",
        json!([
            cosigner_entry(),
            {"id": "cosigner-bank-a", "role": "auditor", "keys": [key(17)]}
        ]),
    );
    assert_eq!(rejection(&twin), schema("/cosigners/1/id"));
    for member in ["id", "role", "keys"] {
        let pointer = format!("/cosigners/0/{member}");
        let value = with(payload(), "/cosigners", json!([cosigner_entry()]));
        assert_eq!(rejection(&without(value, &pointer)), schema(&pointer));
    }
    let value = with(payload(), "/cosigners", json!([cosigner_entry()]));
    assert_eq!(
        rejection(&with(value, "/cosigners/0/role", "banker".into())),
        (Code::EnumUnknown, "/cosigners/0/role".into())
    );
}

#[test]
fn a_kid_of_a_cosigner_is_unique_in_the_whole_bundle() {
    for (list, holder) in [
        ("/deciders/0/keys/0", key(15)),
        ("/issuers/0/keys/0", key(3)),
        ("/witnesses/0/keys/0", key(6)),
    ] {
        let entry = json!({"id": "cosigner-bank-a", "role": "bank", "keys": [holder]});
        let value = with(payload(), "/cosigners", json!([entry]));
        assert_eq!(
            rejection(&value),
            schema("/cosigners/0/keys/0/kid"),
            "{list}"
        );
    }
    let entry = json!({"id": "cosigner-bank-a", "role": "bank", "keys": [key(16), key(16)]});
    assert_eq!(
        rejection(&with(payload(), "/cosigners", json!([entry]))),
        schema("/cosigners/0/keys/1/kid")
    );
}

#[test]
fn a_label_is_one_to_256_bytes() {
    let longest = "a".repeat(256);
    parse(&with(payload(), "/logs/0/origin", longest.into())).expect("256 bytes");
    let too_long = "a".repeat(257);
    assert_eq!(
        rejection(&with(payload(), "/logs/0/origin", too_long.into())),
        schema("/logs/0/origin")
    );
}

#[test]
fn a_key_may_expire_the_moment_it_becomes_valid_and_not_before() {
    let at = IAT - 86_400;
    let same = with(payload(), "/issuers/0/keys/0/exp", at.into());
    parse(&same).expect("nbf equal to exp");
    let earlier = with(payload(), "/issuers/0/keys/0/exp", (at - 1).into());
    assert_eq!(rejection(&earlier), schema("/issuers/0/keys/0/exp"));
}

#[test]
fn only_a_known_name_has_a_value() {
    assert_eq!(Extensible::Known(Alg::Es256).known(), Some(&Alg::Es256));
    assert_eq!(Extensible::<Alg>::Other("ML-DSA-87".into()).known(), None);
    let later = with(payload(), "/profile", "glemo-trust-bundle/1.1".into());
    let later = with(later, "/issuers/0/keys/0/alg", "ML-DSA-87".into());
    let bundle = parse(&later).expect("an algorithm of a later minor");
    assert_eq!(bundle.issuers[0].keys[0].alg.known(), None);
    assert_eq!(bundle.issuers[0].keys[1].alg.known(), Some(&Alg::Es256));
}

fn status_entry(n: usize, iss: &str, prefix: &str) -> Value {
    json!({"iss": iss, "uri_prefix": prefix, "keys": [key(n)]})
}

fn with_status_issuers(entries: &[(&str, &str)]) -> Value {
    let mut value = payload();
    value["status_list_issuers"] = Value::Array(
        entries
            .iter()
            .enumerate()
            .map(|(index, (iss, prefix))| status_entry(40 + index, iss, prefix))
            .collect(),
    );
    value
}

#[test]
fn a_status_list_prefix_ends_in_a_slash_and_has_no_query_or_fragment() {
    for prefix in [
        "https://status.glemo.io",
        "https://status.glemo.io/receipts",
        "https://status.glemo.io/rec",
        "https://status.glemo",
        "https://status.glemo.io/receipts/2026-11/0",
        "https://status.glemo.io/r/?",
        "https://status.glemo.io/r/?x=1/",
        "https://status.glemo.io/r/#",
        "https://status.glemo.io/r/#a/",
        "https://status.glemo.io/r?x=/",
        "https://",
        "https:///",
        "https:///receipts/",
        "https://?/",
    ] {
        assert_eq!(
            rejection(&with(
                payload(),
                "/status_list_issuers/0/uri_prefix",
                prefix.into()
            )),
            schema("/status_list_issuers/0/uri_prefix"),
            "{prefix}"
        );
    }
    for prefix in [
        "https://status.glemo.io/",
        "https://status.glemo.io/receipts/",
        "https://status.glemo.io:8443/a/b/",
    ] {
        let bundle = parse(&with(
            payload(),
            "/status_list_issuers/0/uri_prefix",
            prefix.into(),
        ))
        .expect("a prefix that ends in a slash");
        assert_eq!(bundle.status_list_issuers[0].uri_prefix, prefix);
    }
}

#[test]
fn no_status_list_prefix_is_a_prefix_of_or_equal_to_another() {
    let a = (
        "https://status-a.glemo.io",
        "https://status.glemo.io/receipts/",
    );
    let equal = (
        "https://status-b.glemo.io",
        "https://status.glemo.io/receipts/",
    );
    let wider = ("https://status-b.glemo.io", "https://status.glemo.io/");
    let deeper = (
        "https://status-b.glemo.io",
        "https://status.glemo.io/receipts/2026-11/",
    );
    for (entries, at) in [
        (vec![a, equal], 1),
        (vec![a, wider], 1),
        (vec![wider, a], 1),
        (vec![a, deeper], 1),
        (vec![deeper, a], 1),
    ] {
        assert_eq!(
            rejection(&with_status_issuers(&entries)),
            schema(&format!("/status_list_issuers/{at}/uri_prefix")),
            "{entries:?}"
        );
    }
    let apart = (
        "https://status-c.glemo.io",
        "https://elsewhere.example/lists/",
    );
    assert_eq!(
        rejection(&with_status_issuers(&[a, apart, wider])),
        schema("/status_list_issuers/2/uri_prefix")
    );
    assert_eq!(
        rejection(&with_status_issuers(&[deeper, apart, a])),
        schema("/status_list_issuers/2/uri_prefix")
    );
    let error = parse(&with_status_issuers(&[a, equal])).expect_err("an overlap");
    assert!(
        error.detail.contains("another status_list_issuers entry"),
        "{error}"
    );
}

#[test]
fn disjoint_status_list_prefixes_are_accepted() {
    let pairs: [[(&str, &str); 2]; 3] = [
        [
            ("https://status-a.glemo.io", "https://status.glemo.io/a/"),
            ("https://status-b.glemo.io", "https://status.glemo.io/b/"),
        ],
        [
            ("https://status-a.glemo.io", "https://status.glemo.io/a/"),
            ("https://status-b.glemo.io", "https://status.glemo.io/ab/"),
        ],
        [
            (
                "https://status-a.glemo.io",
                "https://status.glemo.io/receipts/",
            ),
            (
                "https://status-b.glemo.io",
                "https://status.glemo.com/receipts/",
            ),
        ],
    ];
    for pair in pairs {
        let bundle = parse(&with_status_issuers(&pair)).expect("disjoint prefixes");
        assert_eq!(bundle.status_list_issuers.len(), 2, "{pair:?}");
    }
}

fn prefix_rejection(prefix: &str) -> Option<BundleError> {
    parse(&with(
        payload(),
        "/status_list_issuers/0/uri_prefix",
        prefix.into(),
    ))
    .err()
}

#[test]
fn a_status_list_prefix_has_one_spelling() {
    for (prefix, detail) in [
        (
            "https://status.glemo.io/%72eceipts/",
            "percent-encoded octet",
        ),
        (
            "https://status.glemo.io/receipts%2F",
            "percent-encoded octet",
        ),
        ("https://status.glemo.io/a%2Fb/", "percent-encoded octet"),
        (
            "https://status.glemo.io//receipts/",
            "empty, \".\" or \"..\" path segment",
        ),
        (
            "https://status.glemo.io/receipts//",
            "empty, \".\" or \"..\" path segment",
        ),
        (
            "https://status.glemo.io//",
            "empty, \".\" or \"..\" path segment",
        ),
        (
            "https://status.glemo.io/./receipts/",
            "empty, \".\" or \"..\" path segment",
        ),
        (
            "https://status.glemo.io/receipts/./",
            "empty, \".\" or \"..\" path segment",
        ),
        (
            "https://status.glemo.io/../receipts/",
            "empty, \".\" or \"..\" path segment",
        ),
        (
            "https://status.glemo.io/receipts/../",
            "empty, \".\" or \"..\" path segment",
        ),
        ("https://status.glemo.io:443/receipts/", "port"),
        ("https://status.glemo.io:00443/receipts/", "port"),
        ("https://status.glemo.io:0443/receipts/", "port"),
        ("https://status.glemo.io:08443/receipts/", "port"),
        ("https://status.glemo.io:0/receipts/", "https URI"),
        ("https://status.glemo.io:65536/receipts/", "https URI"),
        ("https://status.glemo.io:/receipts/", "https URI"),
        ("https://Status.glemo.io/receipts/", "https URI"),
        ("HTTPS://status.glemo.io/receipts/", "https URI"),
        ("https://status.glemo.io./receipts/", "https URI"),
        ("https://user@status.glemo.io/receipts/", "https URI"),
        ("https:///receipts/", "https URI"),
    ] {
        let error = prefix_rejection(prefix).unwrap_or_else(|| panic!("{prefix} is accepted"));
        assert_eq!(error.code, Code::Schema, "{prefix}");
        assert_eq!(error.path, "/status_list_issuers/0/uri_prefix", "{prefix}");
        assert!(error.detail.contains(detail), "{prefix}: {error}");
    }
    for prefix in [
        "https://status.glemo.io/",
        "https://status.glemo.io/receipts/",
        "https://host/a/b/",
        "https://status.glemo.io:8443/a/",
        "https://status.glemo.io:1/a/",
        "https://status.glemo.io:65535/a/",
        "https://status.glemo.io:444/a/",
        "https://s-1.h2-3.example/a-b/c_d/e.f/",
        "https://status.glemo.io/a./b../...x/",
    ] {
        assert!(prefix_rejection(prefix).is_none(), "{prefix}");
    }
}

fn segment() -> impl Strategy<Value = String> {
    "[a-z0-9][a-z0-9-]{0,5}".prop_map(String::from)
}

proptest! {
    #[test]
    fn no_accepted_prefix_has_a_second_accepted_spelling(
        host in "[a-z][a-z0-9]{0,8}(-[a-z0-9]{1,3})?\\.example",
        port in prop::option::of(prop::sample::select(vec!["1", "80", "444", "8443", "65535"])),
        segments in prop::collection::vec(segment(), 1..4),
    ) {
        let authority = port.map_or(host.clone(), |port| format!("{host}:{port}"));
        let path = format!("/{}/", segments.join("/"));
        let canonical = format!("https://{authority}{path}");
        prop_assert!(prefix_rejection(&canonical).is_none(), "{canonical}");
        let first = &segments[0];
        let mut spellings = vec![
            format!("https://{authority}/.{path}"),
            format!("https://{authority}/{first}/../{}/", segments.join("/")),
            format!("https://{authority}/{path}"),
            format!("https://{authority}{path}/"),
            format!(
                "https://{authority}/%{:02x}{}/",
                first.as_bytes()[0],
                &segments.join("/")[1..]
            ),
        ];
        spellings.push(format!("https://{host}:443{path}"));
        spellings.push(format!("https://{host}:00443{path}"));
        if let Some(port) = port {
            spellings.push(format!("https://{host}:0{port}{path}"));
        }
        for spelling in spellings {
            prop_assert!(prefix_rejection(&spelling).is_some(), "{spelling} is a spelling of {canonical}");
        }
    }
}

const ADDRESS: &str = "must name a host by a DNS name, not by an address";

const LOOPBACK_SPELLINGS: [&str; 5] = [
    "https://127.0.0.1/r/",
    "https://2130706433/r/",
    "https://127.1/r/",
    "https://0x7f000001/r/",
    "https://0177.0.0.1/r/",
];

fn assert_address_rejection(error: Option<BundleError>, prefix: &str) {
    let error = error.unwrap_or_else(|| panic!("{prefix} is accepted"));
    assert_eq!(error.code, Code::Schema, "{prefix}");
    assert_eq!(error.path, "/status_list_issuers/0/uri_prefix", "{prefix}");
    assert_eq!(error.detail, ADDRESS, "{prefix}");
}

#[test]
fn a_status_list_prefix_names_its_host_by_a_dns_name() {
    for prefix in LOOPBACK_SPELLINGS.into_iter().chain([
        "https://10.0.0.1:8443/r/",
        "https://status.123/r/",
        "https://status.glemo.0/r/",
        "https://status.0x7f/r/",
        "https://h.example.0x1/r/",
        "https://status.glemo.9io/r/",
        "https://1e/r/",
    ]) {
        assert_address_rejection(prefix_rejection(prefix), prefix);
    }
    for prefix in [
        "https://1.example/r/",
        "https://a1.example/r/",
        "https://example.co1/r/",
        "https://status.glemo.io/receipts/",
        "https://127.0.0.1.example/r/",
        "https://0x7f000001.example:8443/r/",
        "https://x0/r/",
    ] {
        assert!(prefix_rejection(prefix).is_none(), "{prefix}");
    }
}

#[test]
fn one_bundle_cannot_list_five_spellings_of_one_address() {
    let issuers: Vec<String> = (0..LOOPBACK_SPELLINGS.len())
        .map(|n| format!("https://s{n}.example"))
        .collect();
    let entries: Vec<(&str, &str)> = issuers
        .iter()
        .map(String::as_str)
        .zip(LOOPBACK_SPELLINGS)
        .collect();
    let error = parse(&with_status_issuers(&entries)).err();
    assert_address_rejection(error, "five spellings of 127.0.0.1");
}

#[test]
fn the_address_rule_applies_to_uri_prefix_only() {
    let bundle = parse(&with_status_issuers(&[(
        "https://127.0.0.1",
        "https://status.glemo.io/receipts/",
    )]))
    .expect("an issuer URL that is an address");
    assert_eq!(bundle.status_list_issuers[0].iss, "https://127.0.0.1");
}

fn host_label() -> impl Strategy<Value = String> {
    "[a-z0-9]([a-z0-9-]{0,4}[a-z0-9])?".prop_map(String::from)
}

proptest! {
    #[test]
    fn an_accepted_prefix_never_has_a_last_host_label_that_begins_with_a_digit(
        labels in prop::collection::vec(host_label(), 1..4),
        port in prop::option::of(prop::sample::select(vec!["1", "8443"])),
    ) {
        let host = labels.join(".");
        let authority = port.map_or(host.clone(), |port| format!("{host}:{port}"));
        let prefix = format!("https://{authority}/r/");
        let address = labels
            .last()
            .and_then(|label| label.bytes().next())
            .is_some_and(|first| first.is_ascii_digit());
        match prefix_rejection(&prefix) {
            None => prop_assert!(!address, "{prefix} is accepted"),
            Some(error) => {
                prop_assert!(address, "{prefix}: {error}");
                prop_assert_eq!(error.detail, ADDRESS, "{}", prefix);
            }
        }
    }

    #[test]
    fn no_spelling_of_an_ipv4_address_is_an_accepted_prefix(address in any::<u32>()) {
        let [a, b, c, d] = address.to_be_bytes();
        for host in [
            format!("{a}.{b}.{c}.{d}"),
            format!("{address}"),
            format!("0x{address:x}"),
            format!("0{address:o}"),
            format!("{a}.{}", address & 0x00ff_ffff),
            format!("{a}.{b}.{}", address & 0xffff),
            format!("0x{a:x}.0x{b:x}.0x{c:x}.0x{d:x}"),
            format!("0{a:o}.0{b:o}.0{c:o}.0{d:o}"),
        ] {
            let prefix = format!("https://{host}/r/");
            let error = prefix_rejection(&prefix);
            prop_assert!(error.is_some(), "{prefix} is accepted");
            prop_assert_eq!(error.map(|error| error.detail), Some(ADDRESS), "{}", prefix);
        }
    }
}

fn many_status_issuers(count: usize, extra: Option<(usize, &str)>) -> Value {
    let mut value = payload();
    let mut entries: Vec<Value> = (0..count)
        .map(|n| {
            json!({
                "iss": format!("https://s{n}.glemo.io"),
                "uri_prefix": format!("https://s{n}.glemo.io/receipts/"),
                "keys": []
            })
        })
        .collect();
    if let Some((index, prefix)) = extra {
        entries[index]["uri_prefix"] = prefix.into();
    }
    value["status_list_issuers"] = Value::Array(entries);
    value
}

#[test]
fn thousands_of_status_list_prefixes_are_checked_for_overlap() {
    let bundle = parse(&many_status_issuers(3000, None)).expect("3000 disjoint prefixes");
    assert_eq!(bundle.status_list_issuers.len(), 3000);
    for (index, prefix, at) in [
        (2999, "https://s5.glemo.io/", 2999),
        (1500, "https://s5.glemo.io/receipts/2026/", 1500),
        (7, "https://s2999.glemo.io/receipts/", 2999),
        (2, "https://s2999.glemo.io/", 2999),
        (2998, "https://s0.glemo.io/receipts/", 2998),
    ] {
        assert_eq!(
            rejection(&many_status_issuers(3000, Some((index, prefix)))),
            schema(&format!("/status_list_issuers/{at}/uri_prefix")),
            "{index} {prefix}"
        );
    }
}

#[test]
fn the_overlap_is_reported_at_the_lowest_later_entry_of_the_overlapping_pairs_found() {
    let a = ("https://a.example", "https://status.glemo.io/a/");
    let b = ("https://b.example", "https://status.glemo.io/b/");
    let under_a = ("https://c.example", "https://status.glemo.io/a/x/");
    let also_under_a = ("https://d.example", "https://status.glemo.io/a/y/");
    for (entries, at) in [
        (vec![a, b, under_a], 2),
        (vec![under_a, b, a], 2),
        (vec![a, under_a, b], 1),
        (vec![b, a, under_a, also_under_a], 2),
        (vec![also_under_a, b, under_a, a], 3),
    ] {
        assert_eq!(
            rejection(&with_status_issuers(&entries)),
            schema(&format!("/status_list_issuers/{at}/uri_prefix")),
            "{entries:?}"
        );
    }
}
