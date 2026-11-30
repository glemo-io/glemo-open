//! Every receipt vector is checked against the libraries of this workspace, to show that a negative vector fails the one
//! check it names and nothing else.
//!
//! The expectations are the ones in `MANIFEST.json`, which were written from the profile text. This file walks steps 1
//! to 7 and 15 of section 3.2 with the parsers and the signature backends that exist, collects every fatal check
//! instead of stopping at the first, and compares the whole list, repeats included, with the manifest. It does not produce expectations, and it
//! is not the verifier.

#![allow(
    clippy::integer_division_remainder_used,
    clippy::std_instead_of_alloc,
    clippy::std_instead_of_core
)]

use base64ct::{Base64UrlUnpadded, Encoding};
use glemo_formats::claims::Claims;
use glemo_formats::envelope::Envelope;
use glemo_formats::{FormatError, jcs, json};
use glemo_vectors::{Corpus, corpus};
use glemo_verify_core::sig::{Es256, MlDsa65, SigError, SignatureBackend};
use glemo_verify_core::trust::TrustBundle;
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::collections::BTreeSet;
use std::sync::LazyLock;

fn generated() -> &'static Corpus {
    static CORPUS: LazyLock<Corpus> = LazyLock::new(corpus);
    &CORPUS
}

/// A file of the inputs of a vector, named by its id or, for a fixture, by its directory.
fn file(id: &str, name: &str) -> Option<&'static [u8]> {
    let dir = if id.contains('/') {
        id.to_owned()
    } else {
        format!("TV-R/{id}")
    };
    generated()
        .files()
        .get(&format!("{dir}/input/{name}"))
        .map(Vec::as_slice)
}

fn decode(text: &str) -> Vec<u8> {
    Base64UrlUnpadded::decode_vec(text).expect("canonical base64url")
}

fn encode(bytes: &[u8]) -> String {
    Base64UrlUnpadded::encode_string(bytes)
}

/// The JCS bytes of a `serde_json` value.
fn canonical(value: &Value) -> Vec<u8> {
    jcs::to_vec(&json::parse(&serde_json::to_vec(value).expect("JSON")).expect("receipt JSON"))
}

#[derive(Default, Debug)]
struct Run {
    fatal: Vec<String>,
    warnings: BTreeSet<String>,
    asserted_by: Option<String>,
}

impl Run {
    fn fail(&mut self, code: &str) {
        self.fatal.push(code.to_owned());
    }

    fn warn(&mut self, code: &str) {
        self.warnings.insert(code.to_owned());
    }
}

struct Signature {
    header: Value,
    signature: Vec<u8>,
    signing_input: Vec<u8>,
}

fn civil(timestamp: u64) -> String {
    let days = i64::try_from(timestamp / 86_400).expect("a date");
    let shifted = days + 719_468;
    let era = shifted.div_euclid(146_097);
    let day_of_era = shifted.rem_euclid(146_097);
    let year_of_era =
        (day_of_era - day_of_era / 1_460 + day_of_era / 36_524 - day_of_era / 146_096) / 365;
    let day_of_year = day_of_era - (365 * year_of_era + year_of_era / 4 - year_of_era / 100);
    let month_index = (5 * day_of_year + 2) / 153;
    let day = day_of_year - (153 * month_index + 2) / 5 + 1;
    let month = if month_index < 10 {
        month_index + 3
    } else {
        month_index - 9
    };
    let year = year_of_era + era * 400 + i64::from(month <= 2);
    format!("{year:04}-{month:02}-{day:02}")
}

fn backend(alg: &str) -> Option<&'static dyn SignatureBackend> {
    match alg {
        "ES256" => Some(&Es256),
        "ML-DSA-65" => Some(&MlDsa65),
        _ => None,
    }
}

fn run(id: &str) -> Run {
    let mut run = Run::default();
    let receipt = file(id, "receipt.json").expect("a receipt");
    let options: Value = serde_json::from_slice(file(id, "options.json").expect("options"))
        .expect("options are JSON");
    let now = options["now"].as_u64().expect("now");
    let historical = options["historical"].as_bool().expect("historical");
    let strict = options["strict_revocation"]
        .as_bool()
        .expect("strict_revocation");
    let skew = options["max_skew"].as_u64().expect("max_skew");

    let pin: [u8; 32] = decode(std::str::from_utf8(file(id, "pin").expect("a pin")).expect("text"))
        .try_into()
        .expect("a 32-byte pin");
    let bundle = TrustBundle::from_anchor(file(id, "trust.json").expect("a bundle"), &pin)
        .unwrap_or_else(|error| panic!("{id}: the trust bundle is accepted: {error}"));
    bundle
        .check_clock(now, historical)
        .unwrap_or_else(|error| panic!("{id}: the trust bundle is current: {error}"));

    // Steps 1 and 2.
    match Envelope::parse(receipt) {
        Ok(_) => {}
        Err(error) => run.fail(error.code().as_str()),
    }

    // The raw object, read without the checks above, so that later steps can be walked for a receipt that failed them.
    let object: Value = serde_json::from_slice(receipt).expect("the receipt is JSON");
    let payload_text = object["payload"].as_str().expect("a payload");
    let payload_bytes = decode(payload_text);
    let signatures: Vec<Signature> = object["signatures"]
        .as_array()
        .expect("signatures")
        .iter()
        .map(|entry| {
            let protected_text = entry["protected"].as_str().expect("protected");
            let protected = decode(protected_text);
            Signature {
                header: serde_json::from_slice(&protected).expect("a header"),
                signature: decode(entry["signature"].as_str().expect("a signature")),
                signing_input: format!("{protected_text}.{payload_text}").into_bytes(),
            }
        })
        .collect();
    let closed = ["ES256", "ML-DSA-65", "EdDSA"];
    if signatures
        .iter()
        .any(|signature| !closed.contains(&signature.header["alg"].as_str().unwrap_or_default()))
    {
        return run;
    }

    // Step 3.
    match json::parse(&payload_bytes) {
        Ok(parsed) => {
            if jcs::to_vec(&parsed) != payload_bytes {
                run.fail("E_CANON");
            }
            if let Err(findings) = Claims::from_value_with_skew(&parsed, skew) {
                for finding in findings {
                    run.fail(finding.code.as_str());
                }
            }
        }
        Err(error) => run.fail(FormatError::code(error).as_str()),
    }
    let claims: Value = serde_json::from_slice(&payload_bytes).expect("the payload is JSON");
    let iat = claims["iat"].as_u64().expect("iat");
    let iss = claims["iss"].as_str().expect("iss");
    let policy = &claims["sig_policy"];
    let signers = policy["signers"].as_array().expect("signers");
    let cosigners = policy["cosigners"].as_array().expect("cosigners");

    // Step 4.
    let kid = |signature: &Signature| {
        signature.header["kid"]
            .as_str()
            .unwrap_or_default()
            .to_owned()
    };
    let alg = |signature: &Signature| {
        signature.header["alg"]
            .as_str()
            .unwrap_or_default()
            .to_owned()
    };
    if signatures.len() < signers.len() {
        run.fail("E_SIG_POLICY_UNMET");
    }
    for (signature, signer) in signatures.iter().zip(signers) {
        if alg(signature) != signer["alg"] || kid(signature) != signer["kid"] {
            run.fail("E_SIG_POLICY_UNMET");
        }
    }
    let signer_algs: Vec<&str> = signers.iter().filter_map(|s| s["alg"].as_str()).collect();
    for required in policy["required_algs"].as_array().expect("required_algs") {
        let required = required.as_str().expect("an alg");
        if signer_algs.iter().filter(|alg| **alg == required).count() != 1 {
            run.fail("E_SIG_POLICY_UNMET");
        }
    }
    if civil(iat).as_str() >= policy["min_pq_from"].as_str().expect("min_pq_from")
        && !signer_algs.contains(&"ML-DSA-65")
    {
        run.fail("E_SIG_POLICY_UNMET");
    }
    let mut cosigner_signatures = Vec::new();
    for extra in signatures.iter().skip(signers.len()) {
        let matched = cosigners.iter().find(|cosigner| {
            cosigner["kid"] == kid(extra).as_str() && cosigner["alg"] == alg(extra).as_str()
        });
        if matched.is_some() {
            cosigner_signatures.push(extra);
        } else {
            run.fail("E_SIG_UNEXPECTED");
        }
    }
    for cosigner in cosigners {
        let present = cosigner_signatures
            .iter()
            .any(|signature| cosigner["kid"] == kid(signature).as_str());
        if cosigner["required"] == true && !present {
            run.fail("E_SIG_POLICY_UNMET");
        }
    }

    // Step 4b.
    let decision = &claims["decision"];
    let mode = decision["mode"].as_str();
    let scope: Vec<&str> = policy["issuer_scope"]
        .as_array()
        .map(|scope| scope.iter().filter_map(Value::as_str).collect())
        .unwrap_or_default();
    match mode {
        Some("evidence" | "client_runtime") => {
            let declared = &policy["decision_signer"];
            run.asserted_by = decision["signed_by"].as_str().map(str::to_owned);
            if declared["required"] != true {
                run.fail("E_DECISION_SIGNER_POLICY");
            } else if decision["signed_by"] != declared["kid"] {
                run.fail("E_DECISION_SIGNER_MISMATCH");
            } else if decision["signature"]["kid"] != declared["kid"] {
                run.fail("E_DECISION_SIGNER_MISSING");
            } else {
                let key = declared["operator_id"]
                    .as_str()
                    .zip(declared["kid"].as_str())
                    .and_then(|(operator, kid)| bundle.decider_key(operator, kid));
                match key {
                    None => run.fail("E_DECISION_KEY_UNKNOWN"),
                    Some(trusted) => {
                        if iat < trusted.entry.nbf || iat > trusted.entry.exp {
                            run.fail("E_DECISION_KEY_NOT_VALID_AT_IAT");
                        }
                        let mut shown = decision.clone();
                        shown
                            .as_object_mut()
                            .expect("an object")
                            .remove("signature");
                        let input = serde_json::json!({
                            "jti": claims["jti"],
                            "policy_hash": claims["policy"]["policy_hash"],
                            "evidence_hash": encode(&Sha256::digest(canonical(&claims["evidence"]))),
                            "decision": shown,
                        });
                        let header = serde_json::json!({
                            "alg": declared["alg"],
                            "kid": declared["kid"],
                            "typ": "glemo-decision+jwt"
                        });
                        let message = format!(
                            "{}.{}",
                            encode(&canonical(&header)),
                            encode(&canonical(&input))
                        );
                        let signature =
                            decode(decision["signature"]["sig"].as_str().unwrap_or_default());
                        let verified = trusted
                            .key()
                            .ok()
                            .zip(backend(declared["alg"].as_str().unwrap_or_default()))
                            .is_some_and(|(key, backend)| {
                                backend.verify(key, message.as_bytes(), &signature).is_ok()
                            });
                        if !verified {
                            run.fail("E_DECISION_SIG_INVALID");
                        }
                    }
                }
            }
            if scope.contains(&"decision") {
                run.fail("E_ISSUER_SCOPE");
            }
        }
        Some("issuer_verdict") => {
            run.warn("W_MODE_ISSUER_VERDICT");
            run.asserted_by = Some(iss.to_owned());
            if !scope.contains(&"decision") {
                run.fail("E_ISSUER_SCOPE");
            }
        }
        _ => {}
    }

    // Steps 5 and 6.
    for signature in signatures.iter().take(signers.len()) {
        let Some(trusted) = bundle.issuer_key(iss, &kid(signature)) else {
            run.fail("E_KEY_UNKNOWN");
            continue;
        };
        let Ok(key) = trusted.key() else {
            run.fail("E_KEY_UNKNOWN");
            continue;
        };
        if key.alg().as_str() != alg(signature) {
            run.fail("E_ALG_MISMATCH");
        }
        if iat < trusted.entry.nbf || iat > trusted.entry.exp {
            run.fail("E_KEY_NOT_VALID_AT_IAT");
        }
        if let Some(revoked_at) = trusted.entry.revoked_at {
            if iat + skew >= revoked_at || strict {
                run.fail("E_KEY_REVOKED");
            } else {
                run.warn("W_KEY_REVOKED_AFTER_IAT");
            }
        }
        match backend(&alg(signature))
            .map(|backend| backend.verify(key, &signature.signing_input, &signature.signature))
        {
            Some(Ok(())) | None => {}
            Some(Err(SigError::HighS)) => run.fail("E_SIG_HIGH_S"),
            Some(Err(_)) => run.fail("E_SIG_INVALID"),
        }
    }
    for signature in cosigner_signatures {
        let required = cosigners.iter().any(|cosigner| {
            cosigner["kid"] == kid(signature).as_str() && cosigner["required"] == true
        });
        let verified = bundle
            .decider_key("operator-bank-a", &kid(signature))
            .and_then(|trusted| trusted.key().ok())
            .zip(backend(&alg(signature)))
            .is_some_and(|(key, backend)| {
                backend
                    .verify(key, &signature.signing_input, &signature.signature)
                    .is_ok()
            });
        if !verified {
            if required {
                run.fail("E_SIG_INVALID");
            } else {
                run.warn("W_COSIGNER_INVALID");
            }
        }
    }

    // Step 7.
    if iat > now + skew {
        run.fail("E_TIME_IAT_FUTURE");
    }
    if let Some(exp) = claims["exp"].as_u64() {
        if now > exp + skew {
            if historical {
                run.warn("W_EXPIRED");
            } else {
                run.fail("E_TIME_EXP");
            }
        }
    }

    // Step 15.
    if let (Some(prev), Some(previous)) = (claims.get("prev"), file(id, "prev.json")) {
        let previous: Value = serde_json::from_slice(previous).expect("a receipt");
        let bytes = decode(previous["payload"].as_str().expect("a payload"));
        let earlier: Value = serde_json::from_slice(&bytes).expect("claims");
        if prev["payload_hash"] != encode(&Sha256::digest(&bytes)).as_str()
            || claims["txn"] != earlier["txn"]
        {
            run.warn("W_PREV_MISMATCH");
        }
    }
    run
}

fn manifest() -> Value {
    serde_json::from_slice(&generated().files()["MANIFEST.json"]).expect("the manifest is JSON")
}

#[test]
fn every_receipt_vector_fails_exactly_the_check_it_names() {
    let manifest = manifest();
    let mut checked = 0;
    for entry in manifest["vectors"].as_array().expect("vectors") {
        if entry["suite"] != "TV-R" || entry.get("deferred").is_some() {
            continue;
        }
        let id = entry["id"].as_str().expect("an id");
        let found = run(id);
        match entry["code"].as_str() {
            Some(code) => assert_eq!(
                found.fatal,
                vec![code.to_owned()],
                "{id}: the fatal checks, in order and with repeats"
            ),
            None => assert!(found.fatal.is_empty(), "{id}: {:?}", found.fatal),
        }
        let expected: BTreeSet<String> = entry["warnings"]
            .as_array()
            .expect("warnings")
            .iter()
            .map(|code| code.as_str().expect("a code").to_owned())
            .collect();
        if entry["code"].is_null() {
            assert_eq!(found.warnings, expected, "{id}: the warnings");
            assert_eq!(
                found.asserted_by.as_deref(),
                entry["asserted_by"]["decision"].as_str(),
                "{id}: asserted_by"
            );
        }
        checked += 1;
    }
    assert_eq!(checked, 45);
}

#[test]
fn the_receipts_of_the_valid_vectors_are_valid_receipts_in_every_part_the_libraries_read() {
    for entry in manifest()["vectors"].as_array().expect("vectors") {
        if entry["suite"] != "TV-R" || entry["result"] != "valid" {
            continue;
        }
        let id = entry["id"].as_str().expect("an id");
        let receipt = file(id, "receipt.json").expect("a receipt");
        let envelope = Envelope::parse(receipt).unwrap_or_else(|error| panic!("{id}: {error}"));
        let parsed = jcs::parse_canonical(envelope.payload())
            .unwrap_or_else(|error| panic!("{id}: {error}"));
        Claims::from_value(&parsed).unwrap_or_else(|findings| panic!("{id}: {findings:?}"));
        assert!(
            envelope
                .unprotected()
                .disclosures()
                .is_some_and(|list| !list.is_empty()),
            "{id}: disclosures"
        );
    }
}

#[test]
fn every_presentation_vector_passes_steps_1_to_7_in_the_libraries_and_is_read_by_them() {
    let mut checked = 0;
    for entry in manifest()["vectors"].as_array().expect("vectors") {
        if entry["suite"] != "TV-P" {
            continue;
        }
        let id = format!("TV-P/{}", entry["id"].as_str().expect("an id"));
        let found = run(&id);
        assert!(found.fatal.is_empty(), "{id}: {:?}", found.fatal);
        let receipt = file(&id, "receipt.json").expect("a receipt");
        let envelope = Envelope::parse(receipt).unwrap_or_else(|error| panic!("{id}: {error}"));
        let parsed = jcs::parse_canonical(envelope.payload())
            .unwrap_or_else(|error| panic!("{id}: {error}"));
        Claims::from_value(&parsed).unwrap_or_else(|findings| panic!("{id}: {findings:?}"));
        checked += 1;
    }
    assert_eq!(checked, 13);
}

/// The signature of the first entry of R-025 and R-008, which the profile rejects although the mathematics accepts it.
fn first_signature(id: &str) -> (Vec<u8>, Vec<u8>) {
    let object: Value =
        serde_json::from_slice(file(id, "receipt.json").expect("a receipt")).expect("JSON");
    let entry = &object["signatures"][0];
    let message = format!(
        "{}.{}",
        entry["protected"].as_str().expect("protected"),
        object["payload"].as_str().expect("payload")
    );
    (
        message.into_bytes(),
        decode(entry["signature"].as_str().expect("signature")),
    )
}

fn published_jwk(label: &str) -> Value {
    let seeds: Value =
        serde_json::from_slice(&generated().files()["keys/seeds.json"]).expect("JSON");
    seeds["keys"]
        .as_array()
        .expect("keys")
        .iter()
        .find(|key| key["label"] == label)
        .unwrap_or_else(|| panic!("{label} is published"))["jwk"]
        .clone()
}

#[test]
fn the_es384_signature_of_r_008_is_a_valid_ecdsa_signature() {
    use p384::ecdsa::signature::Verifier as _;
    let jwk = published_jwk("other/es384");
    let mut point = vec![4u8];
    point.extend(decode(jwk["x"].as_str().expect("x")));
    point.extend(decode(jwk["y"].as_str().expect("y")));
    let key = p384::ecdsa::VerifyingKey::from_sec1_bytes(&point).expect("a P-384 key");
    let (message, signature) = first_signature("R-008");
    let signature = p384::ecdsa::Signature::from_slice(&signature).expect("96 bytes");
    key.verify(&message, &signature)
        .expect("the ES384 signature verifies");
}

#[test]
fn the_high_s_signature_of_r_025_is_a_valid_ecdsa_signature() {
    use p256::ecdsa::signature::Verifier as _;
    let jwk = published_jwk("issuer/es256");
    let mut point = vec![4u8];
    point.extend(decode(jwk["x"].as_str().expect("x")));
    point.extend(decode(jwk["y"].as_str().expect("y")));
    let key = p256::ecdsa::VerifyingKey::from_sec1_bytes(&point).expect("a P-256 key");
    let (message, signature) = first_signature("R-025");
    let signature = p256::ecdsa::Signature::from_slice(&signature).expect("64 bytes");
    assert_ne!(signature.normalize_s(), signature, "s is in the upper half");
    key.verify(&message, &signature)
        .expect("the signature verifies");
}

fn digests(value: &Value, out: &mut Vec<String>) {
    match value {
        Value::Object(members) => {
            for (name, member) in members {
                if name == "_sd" {
                    out.extend(
                        member
                            .as_array()
                            .expect("_sd")
                            .iter()
                            .map(|d| d.as_str().expect("a digest").to_owned()),
                    );
                } else {
                    digests(member, out);
                }
            }
        }
        Value::Array(items) => items.iter().for_each(|item| digests(item, out)),
        _ => {}
    }
}

#[test]
fn every_disclosure_of_every_receipt_hashes_to_one_digest_of_its_payload() {
    for (path, bytes) in generated().files() {
        let defective = ["P-003", "P-004"]
            .iter()
            .any(|id| path.starts_with(&format!("TV-P/{id}/")));
        if !path.ends_with("/input/receipt.json") || defective {
            continue;
        }
        let object: Value = serde_json::from_slice(bytes).expect("a receipt");
        let claims: Value =
            serde_json::from_slice(&decode(object["payload"].as_str().expect("payload")))
                .expect("claims");
        let mut listed = Vec::new();
        digests(&claims, &mut listed);
        let disclosures = object["signatures"][0]["header"]["disclosures"]
            .as_array()
            .expect("disclosures");
        for disclosure in disclosures {
            let text = disclosure.as_str().expect("a disclosure");
            let digest = encode(&Sha256::digest(text.as_bytes()));
            assert_eq!(
                listed.iter().filter(|listed| **listed == digest).count(),
                1,
                "{path}: {text}"
            );
            let parsed: Value = serde_json::from_slice(&decode(text)).expect("a JSON array");
            assert!(
                matches!(parsed.as_array().map(Vec::len), Some(2 | 3)),
                "{path}"
            );
        }
    }
}

const AUTHORIZATION: &str = "fixtures/authorization-receipt-with-mandate";

#[test]
fn the_authorization_receipt_fixture_is_valid_with_its_mandate() {
    let receipt = file(AUTHORIZATION, "receipt.json").expect("the fixture receipt");
    let envelope = Envelope::parse(receipt).expect("steps 1 and 2");
    let parsed = jcs::parse_canonical(envelope.payload()).expect("a canonical payload");
    let claims = Claims::from_value(&parsed).unwrap_or_else(|findings| panic!("{findings:?}"));
    assert!(claims.mandate.is_some());
    assert!(claims.decision.mode.is_none());
    assert!(claims.decision.signed_by.is_none());
    assert!(claims.decision.signature.is_none());
    assert!(claims.sig_policy.decision_signer.is_none());
    let found = run(AUTHORIZATION);
    assert!(found.fatal.is_empty(), "{:?}", found.fatal);
    assert!(found.warnings.is_empty(), "{:?}", found.warnings);
    assert_eq!(found.asserted_by, None);
}

#[test]
fn r_020_is_the_authorization_fixture_without_its_mandate() {
    let claims = |dir: &str| -> Value {
        let object: Value =
            serde_json::from_slice(file(dir, "receipt.json").expect("a receipt")).expect("JSON");
        serde_json::from_slice(&decode(object["payload"].as_str().expect("payload")))
            .expect("claims")
    };
    let mut fixture = claims(AUTHORIZATION);
    fixture
        .as_object_mut()
        .expect("an object")
        .remove("mandate")
        .expect("a mandate");
    assert_eq!(claims("R-020"), fixture);
}

/// One way in which a verifier written elsewhere can be wrong in step 10, which the walk below can be told to have.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Defect {
    SkipsEs256,
    SkipsMlDsa65,
    TakesAnyKeyOfTheBundle,
    TakesAKeyFromAnyStatusEntry,
    IgnoresTheKeyWindow,
    SelectsTheKeyByAlgorithm,
    IgnoresRevokedAt,
    AcceptSuspendedAcceptsEverything,
    AcceptsAPolicyInACompactToken,
    IgnoresStatusMaxAge,
    TakesAnExpiredListForNoInformation,
    ReadsAnIndexBeyondTheListAsValid,
    ReadsAListOlderThanTheReceipt,
    IgnoresHistoricalMode,
    AcceptsAListFromTheFuture,
}

/// A key found in the JSON of the trust bundle.
struct FoundKey {
    alg: String,
    nbf: u64,
    exp: u64,
    revoked_at: Option<u64>,
    key: glemo_verify_core::sig::PublicKey,
}

/// The key that a verifier reading the JSON of the bundle itself takes for a signature `kid` of algorithm `alg` of a
/// list `sub`: in the `status_list_issuers` entry whose `uri_prefix` starts `sub`, the key whose `kid` it is.
fn find_status_key(
    bundle: &Value,
    sub: &str,
    kid: &str,
    alg: &str,
    defect: Option<Defect>,
) -> Option<FoundKey> {
    let status = bundle["status_list_issuers"].as_array().expect("entries");
    let mut holders: Vec<&Value> = status
        .iter()
        .filter(|entry| {
            defect == Some(Defect::TakesAKeyFromAnyStatusEntry)
                || defect == Some(Defect::TakesAnyKeyOfTheBundle)
                || sub.starts_with(entry["uri_prefix"].as_str().expect("a prefix"))
        })
        .collect();
    if defect == Some(Defect::TakesAnyKeyOfTheBundle) {
        for section in ["issuers", "logs", "deciders"] {
            holders.extend(bundle[section].as_array().expect("entries"));
        }
    }
    let key = holders
        .into_iter()
        .flat_map(|entry| entry["keys"].as_array().expect("keys"))
        .find(|key| {
            if defect == Some(Defect::SelectsTheKeyByAlgorithm) {
                key["alg"] == alg
            } else {
                key["kid"] == kid
            }
        })?;
    let jwk = json::parse(&serde_json::to_vec(&key["jwk"]).expect("JSON")).ok()?;
    Some(FoundKey {
        alg: key["alg"].as_str()?.to_owned(),
        nbf: key["nbf"].as_u64()?,
        exp: key["exp"].as_u64()?,
        revoked_at: key["revoked_at"].as_u64(),
        key: glemo_verify_core::sig::PublicKey::from_jwk(&jwk).ok()?,
    })
}

/// What the walk finds: the fatal codes, the warnings, and whether no state was read.
type Outcome = (Vec<String>, BTreeSet<String>, bool);

/// Step 10 walked with the status list parser, its own key lookup over the JSON of the bundle and the signature
/// backends, collecting every fatal check, with `defect` as the one thing the walker gets wrong; `unknown` is set when
/// no state is read.
fn status_run(id: &str) -> (Run, bool) {
    let (run, unknown) = status_walk(id, None);
    (run, unknown)
}

#[allow(clippy::too_many_lines)]
fn status_walk(id: &str, defect: Option<Defect>) -> (Run, bool) {
    use glemo_formats::status_list::{StatusListToken, TokenForm};
    let mut run = Run::default();
    let path = |name: &str| {
        generated()
            .files()
            .get(&format!("TV-S/{id}/input/{name}"))
            .map(Vec::as_slice)
    };
    let options: Value =
        serde_json::from_slice(path("options.json").expect("options")).expect("JSON");
    let now = options["now"].as_u64().expect("now");
    let skew = options["max_skew"].as_u64().expect("max_skew");
    let accept_suspended = options["accept_suspended"].as_bool().unwrap_or(false);
    let historical = options["historical"].as_bool().unwrap_or(false)
        && defect != Some(Defect::IgnoresHistoricalMode);
    let max_age = options["status_max_age"].as_u64();
    let pin: [u8; 32] = decode(std::str::from_utf8(path("pin").expect("a pin")).expect("text"))
        .try_into()
        .expect("a 32-byte pin");
    let _accepted = TrustBundle::from_anchor(path("trust.json").expect("a bundle"), &pin)
        .unwrap_or_else(|error| panic!("{id}: the trust bundle is accepted: {error}"));
    let bundle_json: Value = {
        let object: Value =
            serde_json::from_slice(path("trust.json").expect("a bundle")).expect("JSON");
        serde_json::from_slice(&decode(object["payload"].as_str().expect("a payload")))
            .expect("the claims of the bundle")
    };
    let receipt: Value =
        serde_json::from_slice(path("receipt.json").expect("a receipt")).expect("JSON");
    let claims: Value =
        serde_json::from_slice(&decode(receipt["payload"].as_str().expect("a payload")))
            .expect("claims");
    let uri = claims["status"]["status_list"]["uri"]
        .as_str()
        .expect("a uri");
    let idx = claims["status"]["status_list"]["idx"]
        .as_u64()
        .expect("an idx");
    let receipt_iat = claims["iat"].as_u64().expect("an iat");
    let bytes = path("status-list.json")
        .or_else(|| path("status-list.jwt"))
        .expect("a status list token");

    let mut signing_input: Option<Vec<u8>> = None;
    let token = match StatusListToken::parse(bytes) {
        Ok(token) => token,
        Err(_)
            if defect == Some(Defect::AcceptsAPolicyInACompactToken)
                && bytes.first() != Some(&b'{') =>
        {
            let text = std::str::from_utf8(bytes).expect("text");
            let parts: Vec<&str> = text.split('.').collect();
            let mut payload: Value = serde_json::from_slice(&decode(parts[1])).expect("claims");
            payload
                .as_object_mut()
                .expect("an object")
                .remove("sig_policy");
            let rewritten = format!(
                "{}.{}.{}",
                parts[0],
                encode(&serde_json::to_vec(&payload).expect("JSON")),
                parts[2]
            );
            signing_input = Some(format!("{}.{}", parts[0], parts[1]).into_bytes());
            let Ok(token) = StatusListToken::parse(rewritten.as_bytes()) else {
                run.fail("E_STATUS_TOKEN");
                return (run, false);
            };
            token
        }
        Err(_) => {
            run.fail("E_STATUS_TOKEN");
            return (run, false);
        }
    };
    if token.sub() != uri {
        run.fail("E_STATUS_TOKEN");
        return (run, false);
    }
    for signature in token.signatures() {
        let name = signature.alg().as_str();
        if (defect == Some(Defect::SkipsEs256) && name == "ES256")
            || (defect == Some(Defect::SkipsMlDsa65) && name == "ML-DSA-65")
        {
            continue;
        }
        let input = signing_input
            .as_deref()
            .unwrap_or_else(|| signature.signing_input());
        let verified = find_status_key(&bundle_json, token.sub(), signature.kid(), name, defect)
            .filter(|found| {
                found.alg == name
                    && (found.revoked_at.is_none() || defect == Some(Defect::IgnoresRevokedAt))
                    && (defect == Some(Defect::IgnoresTheKeyWindow)
                        || (token.iat() >= found.nbf && token.iat() <= found.exp))
            })
            .zip(backend(name))
            .is_some_and(|(found, backend)| {
                backend
                    .verify(&found.key, input, signature.signature())
                    .is_ok()
            });
        if !verified {
            run.fail("E_STATUS_TOKEN");
            return (run, false);
        }
    }
    if token.iat() > now + skew && defect != Some(Defect::AcceptsAListFromTheFuture) {
        run.fail("E_STATUS_TOKEN");
        return (run, false);
    }
    let Ok(list) = token.inflate() else {
        run.fail("E_STATUS_TOKEN");
        return (run, false);
    };
    let entry = match list.get(idx) {
        Some(entry) => entry,
        None if defect == Some(Defect::ReadsAnIndexBeyondTheListAsValid) => 0,
        None => {
            run.fail("E_STATUS_TOKEN");
            return (run, false);
        }
    };
    if token.form() == TokenForm::Compact {
        run.warn("W_STATUS_CLASSICAL_ONLY");
    }
    let limit = if defect == Some(Defect::IgnoresStatusMaxAge) {
        token.ttl()
    } else {
        max_age.or(token.ttl())
    };
    let expired = now > token.exp() + skew;
    if limit.is_some_and(|limit| now.saturating_sub(token.iat()) > limit) || expired {
        run.warn("W_STATUS_STALE");
    }
    if token.iat() + skew < receipt_iat && defect != Some(Defect::ReadsAListOlderThanTheReceipt) {
        return (run, true);
    }
    let terminal = entry == 1 || entry == 3;
    if expired
        && !historical
        && (!terminal || defect == Some(Defect::TakesAnExpiredListForNoInformation))
    {
        return (run, true);
    }
    match entry {
        1 | 3 if defect == Some(Defect::AcceptSuspendedAcceptsEverything) && accept_suspended => {
            run.warn("W_STATUS_SUSPENDED");
        }
        1 => run.fail("E_STATUS_INVALID"),
        2 if accept_suspended => run.warn("W_STATUS_SUSPENDED"),
        2 => run.fail("E_STATUS_SUSPENDED"),
        3 => run.fail("E_STATUS_CONSUMED"),
        _ => {}
    }
    (run, false)
}

/// What the manifest and the frozen report of `id` say a verifier must find.
fn status_expected(id: &str) -> Outcome {
    let entry = manifest()["vectors"]
        .as_array()
        .expect("vectors")
        .iter()
        .find(|entry| entry["suite"] == "TV-S" && entry["id"] == id)
        .expect("a listed vector")
        .clone();
    let fatal: Vec<String> = entry["code"]
        .as_str()
        .map(str::to_owned)
        .into_iter()
        .collect();
    let warnings = entry["warnings"]
        .as_array()
        .expect("warnings")
        .iter()
        .map(|code| code.as_str().expect("a code").to_owned())
        .collect();
    let frozen: Value =
        serde_json::from_slice(&generated().files()[&format!("TV-S/{id}/expected/report.json")])
            .expect("JSON");
    (fatal, warnings, frozen["status"]["state"] == "unknown")
}

fn status_outcome(id: &str, defect: Option<Defect>) -> Outcome {
    let (run, unknown) = status_walk(id, defect);
    (run.fatal, run.warnings, unknown)
}

#[test]
fn a_verifier_with_one_defect_fails_a_vector_of_the_corpus_that_the_readme_names() {
    let ids: Vec<String> = (1..=26).map(|n| format!("S-{n:03}")).collect();
    for id in &ids {
        assert_eq!(
            status_outcome(id, None),
            status_expected(id),
            "{id}: the walk without a defect"
        );
    }
    for (defect, caught_by) in [
        (Defect::SkipsEs256, vec!["S-011", "S-014", "S-025", "S-026"]),
        (Defect::SkipsMlDsa65, vec!["S-012"]),
        (Defect::TakesAnyKeyOfTheBundle, vec!["S-013", "S-024"]),
        (Defect::TakesAKeyFromAnyStatusEntry, vec!["S-024"]),
        (Defect::IgnoresTheKeyWindow, vec!["S-025"]),
        (Defect::SelectsTheKeyByAlgorithm, vec!["S-026"]),
        (Defect::IgnoresRevokedAt, vec!["S-014"]),
        (
            Defect::AcceptSuspendedAcceptsEverything,
            vec!["S-015", "S-016"],
        ),
        (Defect::AcceptsAPolicyInACompactToken, vec!["S-017"]),
        (Defect::IgnoresStatusMaxAge, vec!["S-018"]),
        (Defect::TakesAnExpiredListForNoInformation, vec!["S-019"]),
        (Defect::ReadsAnIndexBeyondTheListAsValid, vec!["S-020"]),
        (Defect::ReadsAListOlderThanTheReceipt, vec!["S-021"]),
        (Defect::IgnoresHistoricalMode, vec!["S-022"]),
        (Defect::AcceptsAListFromTheFuture, vec!["S-023"]),
    ] {
        let failing: Vec<&str> = ids
            .iter()
            .map(String::as_str)
            .filter(|id| status_outcome(id, Some(defect)) != status_expected(id))
            .collect();
        assert_eq!(failing, caught_by, "{defect:?} fails exactly these vectors");
    }
}

#[test]
fn every_status_vector_fails_exactly_the_check_it_names_in_the_libraries() {
    let mut checked = 0;
    for entry in manifest()["vectors"].as_array().expect("vectors") {
        if entry["suite"] != "TV-S" {
            continue;
        }
        let id = entry["id"].as_str().expect("an id");
        let (found, unknown) = status_run(id);
        match entry["code"].as_str() {
            Some(code) => assert_eq!(found.fatal, vec![code.to_owned()], "{id}"),
            None => assert!(found.fatal.is_empty(), "{id}: {:?}", found.fatal),
        }
        let expected: BTreeSet<String> = entry["warnings"]
            .as_array()
            .expect("warnings")
            .iter()
            .map(|code| code.as_str().expect("a code").to_owned())
            .collect();
        assert_eq!(found.warnings, expected, "{id}: the warnings");
        let required = file_of(id, "options.json")["require_status"] == true;
        let result = if !found.fatal.is_empty() {
            "invalid"
        } else if unknown && required {
            "indeterminate"
        } else {
            "valid"
        };
        assert_eq!(entry["result"], result, "{id}");
        checked += 1;
    }
    assert_eq!(checked, 26);
}

fn file_of(id: &str, name: &str) -> Value {
    serde_json::from_slice(&generated().files()[&format!("TV-S/{id}/input/{name}")]).expect("JSON")
}

#[test]
fn every_status_vector_passes_steps_1_to_7_in_the_libraries_and_is_read_by_them() {
    for number in 1..=26 {
        let id = format!("TV-S/S-{number:03}");
        let found = run(&id);
        assert!(found.fatal.is_empty(), "{id}: {:?}", found.fatal);
        let receipt = file(&id, "receipt.json").expect("a receipt");
        let envelope = Envelope::parse(receipt).unwrap_or_else(|error| panic!("{id}: {error}"));
        let parsed = jcs::parse_canonical(envelope.payload())
            .unwrap_or_else(|error| panic!("{id}: {error}"));
        Claims::from_value(&parsed).unwrap_or_else(|findings| panic!("{id}: {findings:?}"));
    }
}
