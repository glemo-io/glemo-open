//! Step 10 of profile section 3.2, the state of a receipt in its status list (profile sections 3.7, 3.8 and 5.5), and
//! the standalone check of a status list token.
//!
//! Every receipt here is signed for real with the public test keys of its issuer, and every token is signed for real
//! with the public test keys of the status list issuer, over a real zlib list. The clock is always given: the receipts
//! were issued at `RECEIPT_IAT` and the list of a test is issued a minute before `NOW` unless the test moves it.

mod common;

use common::bundle::{self, Roots, Signer, canonical};
use common::token::{ENTRIES, LIFETIME, Signing, Token, corrupt, map_signature};
use common::{b64, b64_decode, join, order_minus, rs};
use glemo_formats::Code;
use glemo_verify_core::trust::TrustBundle;
use glemo_verify_core::{
    Check, CheckStatus, Inputs, Report, Result3, StatusState, VerifyOptions, verify_receipt,
    verify_status_list_token,
};
use miniz_oxide::deflate::compress_to_vec_zlib;
use serde_json::{Value, json};
use std::fs;
use std::path::PathBuf;

const RECEIPT_IAT: u64 = 1_793_534_400;
const NOW: u64 = RECEIPT_IAT + 120;
const SKEW: u64 = 300;
const LIST_IAT: u64 = NOW - 60;
const LIST_EXP: u64 = LIST_IAT + LIFETIME;
const TTL: u64 = 3600;
const BUNDLE_IAT: u64 = 1_793_434_400;
const MAX_INT: u64 = (1 << 53) - 1;
const URI: &str = "https://status.glemo.io/receipts/2026-11/07";
const IDX: u64 = 184_234;
const VALID: u8 = 0;
const INVALID: u8 = 1;
const SUSPENDED: u8 = 2;
const CONSUMED: u8 = 3;

const FATAL: [(u8, StatusState, Code, &str); 3] = [
    (
        INVALID,
        StatusState::Invalid,
        Code::StatusInvalid,
        "INVALID",
    ),
    (
        SUSPENDED,
        StatusState::Suspended,
        Code::StatusSuspended,
        "SUSPENDED",
    ),
    (
        CONSUMED,
        StatusState::Consumed,
        Code::StatusConsumed,
        "CONSUMED",
    ),
];

const NO_KEY: &str = "is not a key of the status list issuer that covers the sub";
const NOT_VERIFY_0: &str = "signature 0 (ES256) does not verify";
const NOT_VERIFY_1: &str = "signature 1 (ML-DSA-65) does not verify";
const SUB: &str = "sub is not the uri";
const FUTURE: &str = "iat is in the future";
const BEYOND: &str = "is beyond the";

fn input(dir: &str, name: &str) -> Vec<u8> {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../vectors");
    fs::read(path.join(dir).join("input").join(name)).expect("a vector file")
}

fn pinned(dir: &str) -> TrustBundle {
    let pin: [u8; 32] = b64_decode(String::from_utf8(input(dir, "pin")).expect("text").trim())
        .try_into()
        .expect("a 32-byte pin");
    TrustBundle::from_anchor(&input(dir, "trust.json"), &pin).expect("the pinned bundle")
}

/// The trust bundle of the test with `edit` applied to its payload, accepted against its pin.
fn accepted_bundle(
    edit: impl FnOnce(&mut Value),
) -> Result<TrustBundle, glemo_verify_core::trust::TrustError> {
    let roots = Roots::new("status-bed");
    let mut payload = bundle::payload(1, BUNDLE_IAT, &roots);
    edit(&mut payload);
    TrustBundle::from_anchor(
        &bundle::signed(&payload, &roots),
        &bundle::payload_hash(&payload),
    )
}

/// The decision receipt of vector R-001, signed again by its issuer after an edit, under a trust bundle whose
/// status list issuers a test can edit.
struct Bed {
    bundle: TrustBundle,
    claims: Value,
    protected: [String; 2],
    issuer: [Signer; 2],
    status: [Signer; 2],
}

impl Bed {
    fn new() -> Self {
        Self::with_bundle(|_| {})
    }

    /// A bed whose status keys are valid at every time a token can name.
    fn wide() -> Self {
        Self::with_bundle(|payload| {
            for index in 0..2 {
                payload["status_list_issuers"][0]["keys"][index]["nbf"] = 0.into();
                payload["status_list_issuers"][0]["keys"][index]["exp"] = MAX_INT.into();
            }
        })
    }

    fn with_bundle(edit: impl FnOnce(&mut Value)) -> Self {
        let bundle = accepted_bundle(edit).expect("the bundle of the test");
        let receipt: Value =
            serde_json::from_slice(&input("TV-R/R-001", "receipt.json")).expect("a receipt");
        let claims: Value =
            serde_json::from_slice(&b64_decode(receipt["payload"].as_str().expect("payload")))
                .expect("claims");
        let protected = |index: usize| {
            receipt["signatures"][index]["protected"]
                .as_str()
                .expect("protected")
                .to_owned()
        };
        Self {
            bundle,
            claims,
            protected: [protected(0), protected(1)],
            issuer: [
                Signer::es256("issuer/es256"),
                Signer::ml_dsa("issuer/ml-dsa-65"),
            ],
            status: [
                Signer::es256("status/es256"),
                Signer::ml_dsa("status/ml-dsa-65"),
            ],
        }
    }

    fn signed(&self, edit: impl FnOnce(&mut Value)) -> Vec<u8> {
        let mut claims = self.claims.clone();
        edit(&mut claims);
        let payload = b64(&canonical(&claims));
        let signatures: Vec<Value> = (0..2)
            .map(|index| {
                let input = format!("{}.{payload}", self.protected[index]);
                json!({
                    "protected": self.protected[index],
                    "signature": b64(&self.issuer[index].sign(input.as_bytes()))
                })
            })
            .collect();
        serde_json::to_vec(&json!({"payload": payload, "signatures": signatures})).expect("JSON")
    }

    fn receipt(&self, idx: u64) -> Vec<u8> {
        self.signed(|claims| claims["status"]["status_list"]["idx"] = idx.into())
    }

    fn token(&self, value: u8) -> Token {
        Token::new(URI, LIST_IAT).ttl(Some(TTL)).with(IDX, value)
    }

    fn general(&self, token: &Token) -> Vec<u8> {
        token.general(&self.status[0], &self.status[1])
    }

    fn compact(&self, token: &Token) -> Vec<u8> {
        token.compact(&self.status[0])
    }

    fn run(&self, token: &[u8], opts: &VerifyOptions) -> Report {
        self.run_with(&self.receipt(IDX), Some(token), opts)
    }

    fn run_with(&self, receipt: &[u8], token: Option<&[u8]>, opts: &VerifyOptions) -> Report {
        let mut inputs = Inputs::new(&self.bundle);
        inputs.status_list_token = token;
        verify_receipt(receipt, &inputs, opts)
    }

    fn alone(&self, token: &[u8], idx: Option<u64>, opts: &VerifyOptions) -> Report {
        verify_status_list_token(token, &self.bundle, idx, opts)
    }
}

fn at(now: u64) -> VerifyOptions {
    VerifyOptions::new(now)
}

fn options() -> VerifyOptions {
    at(NOW)
}

fn failing(report: &Report) -> Vec<(&str, Code)> {
    report
        .checks
        .iter()
        .filter(|check| check.status == CheckStatus::Fail)
        .map(|check| (check.id.as_str(), check.code.expect("a failure has a code")))
        .collect()
}

fn check<'r>(report: &'r Report, id: &str) -> &'r Check {
    report
        .checks
        .iter()
        .find(|check| check.id == id)
        .unwrap_or_else(|| panic!("the report has a {id} check: {:?}", report.checks))
}

fn ids(report: &Report) -> Vec<&str> {
    report
        .checks
        .iter()
        .map(|check| check.id.as_str())
        .collect()
}

fn status_checks(report: &Report) -> Vec<(&str, CheckStatus, Option<Code>, &str)> {
    report
        .checks
        .iter()
        .filter(|check| check.id.starts_with("status"))
        .map(|check| {
            (
                check.id.as_str(),
                check.status,
                check.code,
                check.detail.as_str(),
            )
        })
        .collect()
}

fn tail(report: &Report) -> Vec<&str> {
    let ids = ids(report);
    let from = ids
        .iter()
        .position(|id| *id == "key_binding")
        .expect("step 9 ran");
    ids[from + 1..].to_vec()
}

fn assert_status(report: &Report, state: StatusState, as_of: Option<u64>) {
    let status = report.status.as_ref().expect("a status object");
    assert_eq!(status.state, state);
    assert_eq!(status.as_of, as_of);
    assert_eq!(status.uri, URI);
    assert_eq!(status.idx, Some(IDX));
}

fn assert_rejected(report: &Report, needle: &str) {
    assert_eq!(report.result, Result3::Invalid, "{:?}", report.checks);
    assert_eq!(failing(report), [("status_token", Code::StatusToken)]);
    let last = report.checks.last().expect("checks");
    assert_eq!(last.id, "status_token");
    assert_eq!(last.status, CheckStatus::Fail);
    assert!(last.detail.contains(needle), "{}", last.detail);
    assert!(report.status.is_none() && report.claims.is_none() && report.transparency.is_none());
    assert_eq!(report.exit_code(), 1);
}

fn assert_valid_with(report: &Report, warnings: &[Code]) {
    assert_eq!(report.result, Result3::Valid, "{:?}", report.checks);
    assert!(failing(report).is_empty(), "{:?}", report.checks);
    assert_eq!(report.warnings(), warnings);
    assert_eq!(report.exit_code(), 0);
}

#[test]
fn a_valid_entry_passes_with_the_date_of_the_list() {
    let bed = Bed::new();
    for token in [
        bed.general(&bed.token(VALID)),
        bed.compact(&bed.token(VALID)),
    ] {
        let report = bed.run(&token, &options());
        let compact = token.first() != Some(&b'{');
        let warnings: &[Code] = if compact {
            &[Code::StatusClassicalOnly, Code::InclusionUnknown]
        } else {
            &[Code::InclusionUnknown]
        };
        assert_valid_with(&report, warnings);
        assert_eq!(
            tail(&report)[..2],
            ["status_token", "status"],
            "the freshness check is emitted only with a warning"
        );
        let state = check(&report, "status");
        assert_eq!((state.status, state.code), (CheckStatus::Pass, None));
        assert!(state.detail.contains("VALID"), "{}", state.detail);
        assert!(
            state.detail.contains(&LIST_IAT.to_string()),
            "the detail names the date of the list: {}",
            state.detail
        );
        assert_status(&report, StatusState::Valid, Some(LIST_IAT));
        assert!(report.claims.is_some() && report.asserted_by.is_some());
        assert!(!report.warnings().contains(&Code::StatusUnknown));
    }
}

#[test]
fn a_general_token_passes_the_token_check_without_a_warning() {
    let bed = Bed::new();
    let report = bed.run(&bed.general(&bed.token(VALID)), &options());
    let token = check(&report, "status_token");
    assert_eq!((token.status, token.code), (CheckStatus::Pass, None));
    assert!(
        token.detail.contains("ES256 and ML-DSA-65"),
        "{}",
        token.detail
    );
}

#[test]
fn invalid_suspended_and_consumed_fail_with_their_code_and_keep_the_state() {
    let bed = Bed::new();
    for (value, state, code, name) in FATAL {
        for token in [
            bed.general(&bed.token(value)),
            bed.compact(&bed.token(value)),
        ] {
            let report = bed.run(&token, &options());
            assert_eq!(report.result, Result3::Invalid, "{name}");
            assert_eq!(failing(&report), [("status", code)], "{name}");
            assert_eq!(report.exit_code(), 1, "{name}");
            let last = report.checks.last().expect("checks");
            assert_eq!(last.id, "status", "{name}");
            assert!(last.detail.contains(name), "{}", last.detail);
            assert!(
                last.detail.contains(&LIST_IAT.to_string()),
                "{}",
                last.detail
            );
            assert_status(&report, state, Some(LIST_IAT));
            assert!(
                report.claims.is_none()
                    && report.asserted_by.is_none()
                    && report.transparency.is_none(),
                "{name}"
            );
            assert_eq!(
                check(&report, "status_token").status,
                if token.first() == Some(&b'{') {
                    CheckStatus::Pass
                } else {
                    CheckStatus::Warn
                },
                "{name}"
            );
        }
    }
}

#[test]
fn accept_suspended_is_valid_with_the_warning_and_changes_nothing_for_invalid_or_consumed() {
    let bed = Bed::new();
    let mut accepting = options();
    accepting.accept_suspended = true;
    let report = bed.run(&bed.general(&bed.token(SUSPENDED)), &accepting);
    assert_valid_with(
        &report,
        &[Code::StatusSuspendedAccepted, Code::InclusionUnknown],
    );
    let state = check(&report, "status");
    assert_eq!(
        (state.status, state.code),
        (CheckStatus::Warn, Some(Code::StatusSuspendedAccepted))
    );
    assert!(
        state.detail.contains("accept_suspended"),
        "{}",
        state.detail
    );
    assert_status(&report, StatusState::Suspended, Some(LIST_IAT));
    for (value, state, code, name) in [FATAL[0], FATAL[2]] {
        let report = bed.run(&bed.general(&bed.token(value)), &accepting);
        assert_eq!(report.result, Result3::Invalid, "{name}");
        assert_eq!(failing(&report), [("status", code)], "{name}");
        assert_status(&report, state, Some(LIST_IAT));
    }
}

#[test]
fn every_state_is_read_from_its_own_two_bits() {
    let bed = Bed::new();
    let token = Token::new(URI, LIST_IAT)
        .with(0, INVALID)
        .with(1, SUSPENDED)
        .with(2, CONSUMED)
        .with(3, VALID)
        .with(4, CONSUMED)
        .with(ENTRIES - 1, SUSPENDED);
    let token = bed.general(&token);
    for (idx, state) in [
        (0, StatusState::Invalid),
        (1, StatusState::Suspended),
        (2, StatusState::Consumed),
        (3, StatusState::Valid),
        (4, StatusState::Consumed),
        (5, StatusState::Valid),
        (ENTRIES - 1, StatusState::Suspended),
    ] {
        let mut accepting = options();
        accepting.accept_suspended = true;
        let report = bed.run_with(&bed.receipt(idx), Some(&token), &accepting);
        let status = report.status.as_ref().expect("a status object");
        assert_eq!(status.state, state, "index {idx}");
        assert_eq!(status.idx, Some(idx));
        assert_eq!(status.as_of, Some(LIST_IAT));
    }
}

#[test]
fn an_index_beyond_the_list_is_a_token_error_and_the_last_entry_is_read() {
    let bed = Bed::new();
    let token = bed.general(&Token::new(URI, LIST_IAT).with(ENTRIES - 1, CONSUMED));
    let last = bed.run_with(&bed.receipt(ENTRIES - 1), Some(&token), &options());
    assert_eq!(failing(&last), [("status", Code::StatusConsumed)]);
    for idx in [ENTRIES, ENTRIES + 1, MAX_INT] {
        let report = bed.run_with(&bed.receipt(idx), Some(&token), &options());
        assert_rejected(&report, BEYOND);
        assert!(
            check(&report, "status_token")
                .detail
                .contains(&idx.to_string()),
            "{}",
            report.checks.last().expect("checks").detail
        );
    }
    let short = bed.general(&Token::new(URI, LIST_IAT).entries(4).with(3, SUSPENDED));
    let inside = bed.run_with(&bed.receipt(3), Some(&short), &options());
    assert_eq!(failing(&inside), [("status", Code::StatusSuspended)]);
    assert_rejected(
        &bed.run_with(&bed.receipt(4), Some(&short), &options()),
        BEYOND,
    );
}

#[test]
fn a_tampered_signature_is_a_token_error_in_every_position() {
    let bed = Bed::new();
    let general = bed.general(&bed.token(VALID));
    assert_rejected(&bed.run(&corrupt(&general, 0), &options()), NOT_VERIFY_0);
    assert_rejected(&bed.run(&corrupt(&general, 1), &options()), NOT_VERIFY_1);
    let compact = bed.compact(&bed.token(VALID));
    assert_rejected(&bed.run(&corrupt(&compact, 0), &options()), NOT_VERIFY_0);
    let forged = |token: &[u8]| {
        let lst = bed.token(INVALID).claims()["status_list"].clone();
        if token.first() == Some(&b'{') {
            let mut object: Value = serde_json::from_slice(token).expect("a token");
            let mut claims: Value =
                serde_json::from_slice(&b64_decode(object["payload"].as_str().expect("payload")))
                    .expect("claims");
            claims["status_list"] = lst;
            object["payload"] = b64(&canonical(&claims)).into();
            serde_json::to_vec(&object).expect("JSON")
        } else {
            let text = core::str::from_utf8(token).expect("text");
            let parts: Vec<&str> = text.split('.').collect();
            let mut claims: Value = serde_json::from_slice(&b64_decode(parts[1])).expect("claims");
            claims["status_list"] = lst;
            let payload = b64(&serde_json::to_vec(&claims).expect("JSON"));
            format!("{}.{payload}.{}", parts[0], parts[2]).into_bytes()
        }
    };
    assert_rejected(&bed.run(&forged(&general), &options()), NOT_VERIFY_0);
    assert_rejected(&bed.run(&forged(&compact), &options()), NOT_VERIFY_0);
}

#[test]
fn a_signature_with_a_high_s_is_refused() {
    let bed = Bed::new();
    let high = |token: &[u8]| {
        map_signature(token, 0, |signature| {
            let (r, s) = rs(&signature);
            join(&r, &order_minus(&s))
        })
    };
    for token in [
        high(&bed.general(&bed.token(VALID))),
        high(&bed.compact(&bed.token(VALID))),
    ] {
        let report = bed.run(&token, &options());
        assert_rejected(&report, NOT_VERIFY_0);
        assert!(
            report
                .checks
                .last()
                .expect("checks")
                .detail
                .contains("above half"),
            "{}",
            report.checks.last().expect("checks").detail
        );
    }
}

#[test]
fn a_token_that_is_not_a_status_list_token_is_a_token_error() {
    let bed = Bed::new();
    for token in [&b"not a token"[..], b"", b"{}", b"a.b.c"] {
        let report = bed.run(token, &options());
        assert_rejected(&report, "not a well-formed status list token");
    }
}

#[test]
fn a_token_signed_by_a_key_that_is_not_a_status_key_is_refused() {
    let bed = Bed::new();
    let token = bed.token(VALID);
    let strangers = [
        Signer::es256("issuer/es256"),
        Signer::es256("log/es256"),
        Signer::es256("witness/bank-a"),
        Signer::es256("decider/bank-a"),
        Signer::es256("stranger/status"),
    ];
    for stranger in &strangers {
        assert_rejected(&bed.run(&token.compact(stranger), &options()), NO_KEY);
        assert_rejected(
            &bed.run(&token.general(stranger, &bed.status[1]), &options()),
            &format!("signature 0 (ES256): the kid {}", stranger.kid),
        );
    }
    for foreign in [
        Signer::ml_dsa("issuer/ml-dsa-65"),
        Signer::ml_dsa("log/ml-dsa-65"),
        Signer::ml_dsa("stranger/status-ml-dsa"),
    ] {
        let report = bed.run(&token.general(&bed.status[0], &foreign), &options());
        assert_rejected(
            &report,
            &format!("signature 1 (ML-DSA-65): the kid {}", foreign.kid),
        );
        assert!(
            report
                .checks
                .last()
                .expect("checks")
                .detail
                .contains(NO_KEY)
        );
    }
}

#[test]
fn a_status_key_listed_also_as_a_log_key_is_a_status_key_because_it_is_listed_there() {
    let log = Signer::es256("log/es256");
    let shared = Bed::with_bundle(|payload| {
        let entry = log.entry(BUNDLE_IAT - 86_400, BUNDLE_IAT + 365 * 86_400);
        payload["status_list_issuers"][0]["keys"]
            .as_array_mut()
            .expect("keys")
            .push(entry);
    });
    let token = shared.token(VALID);
    let report = shared.run(&token.compact(&log), &options());
    assert_valid_with(
        &report,
        &[Code::StatusClassicalOnly, Code::InclusionUnknown],
    );
    let alone = Bed::new();
    assert_rejected(&alone.run(&token.compact(&log), &options()), NO_KEY);
}

#[test]
fn a_key_of_an_entry_whose_prefix_does_not_cover_the_sub_is_refused() {
    let other = Signer::es256("status/other");
    let bed = Bed::with_bundle(|payload| {
        payload["status_list_issuers"]
            .as_array_mut()
            .expect("issuers")
            .push(json!({
                "iss": "https://status.other.example",
                "uri_prefix": "https://other.example/lists/",
                "keys": [other.entry(BUNDLE_IAT - 86_400, BUNDLE_IAT + 365 * 86_400)]
            }));
    });
    let token = bed.token(VALID);
    assert_rejected(&bed.run(&token.compact(&other), &options()), NO_KEY);
    assert_rejected(
        &bed.run(&token.general(&other, &bed.status[1]), &options()),
        NO_KEY,
    );
    let moved = bed.token(VALID).sub("https://other.example/lists/1");
    let mut inputs = Inputs::new(&bed.bundle);
    let receipt = bed.signed(|claims| {
        claims["status"]["status_list"]["uri"] = "https://other.example/lists/1".into();
        claims["status"]["status_list"]["idx"] = IDX.into();
    });
    let signed_by_the_other_entry = moved.compact(&other);
    inputs.status_list_token = Some(&signed_by_the_other_entry);
    let report = verify_receipt(&receipt, &inputs, &options());
    assert_eq!(report.result, Result3::Valid, "{:?}", report.checks);
    let signed_by_the_first_entry = moved.compact(&bed.status[0]);
    inputs.status_list_token = Some(&signed_by_the_first_entry);
    let report = verify_receipt(&receipt, &inputs, &options());
    assert_rejected(&report, NO_KEY);
}

#[test]
fn a_prefix_starts_the_sub_and_only_the_entry_that_covers_the_list_signs_it() {
    let sibling = Signer::es256("status/sibling");
    let longer = Signer::es256("status/longer");
    let bed = Bed::with_bundle(|payload| {
        let issuers = payload["status_list_issuers"]
            .as_array_mut()
            .expect("issuers");
        issuers.push(json!({
            "iss": "https://status-sibling.glemo.io",
            "uri_prefix": "https://status.glemo.io/receipts-2027/",
            "keys": [sibling.entry(BUNDLE_IAT - 86_400, BUNDLE_IAT + 365 * 86_400)]
        }));
        issuers.push(json!({
            "iss": "https://status-longer.glemo.io",
            "uri_prefix": "https://status.glemo.io/receipt/",
            "keys": [longer.entry(BUNDLE_IAT - 86_400, BUNDLE_IAT + 365 * 86_400)]
        }));
    });
    let token = bed.token(VALID);
    for report in [
        bed.run(&token.compact(&bed.status[0]), &options()),
        bed.run(&token.general(&bed.status[0], &bed.status[1]), &options()),
    ] {
        assert_eq!(report.result, Result3::Valid, "{:?}", report.checks);
        assert_status(&report, StatusState::Valid, Some(LIST_IAT));
    }
    for stranger in [&sibling, &longer] {
        assert_rejected(&bed.run(&token.compact(stranger), &options()), NO_KEY);
        assert_rejected(
            &bed.run(&token.general(stranger, &bed.status[1]), &options()),
            NO_KEY,
        );
    }
}

#[test]
fn an_issuer_cannot_speak_for_another_because_the_bundle_refuses_overlapping_prefixes() {
    let other = Signer::es256("status/other-tenant");
    for (prefix, at, detail) in [
        (
            "https://status.glemo",
            "/status_list_issuers/1/uri_prefix",
            "must end in a slash",
        ),
        (
            "https://status.glemo.io/rec",
            "/status_list_issuers/1/uri_prefix",
            "must end in a slash",
        ),
        (
            "https://status.glemo.io/receipts/2026-11/0",
            "/status_list_issuers/1/uri_prefix",
            "must end in a slash",
        ),
        (
            "https://status.glemo.io/",
            "/status_list_issuers/1/uri_prefix",
            "another status_list_issuers entry",
        ),
        (
            "https://status.glemo.io/receipts/",
            "/status_list_issuers/1/uri_prefix",
            "another status_list_issuers entry",
        ),
        (
            "https://status.glemo.io/receipts/2026-11/",
            "/status_list_issuers/1/uri_prefix",
            "another status_list_issuers entry",
        ),
    ] {
        let error = accepted_bundle(|payload| {
            payload["status_list_issuers"]
                .as_array_mut()
                .expect("issuers")
                .push(json!({
                    "iss": "https://status.other-tenant.example",
                    "uri_prefix": prefix,
                    "keys": [other.entry(BUNDLE_IAT - 86_400, BUNDLE_IAT + 365 * 86_400)]
                }));
        })
        .expect_err(prefix);
        assert_eq!(error.code, Code::Schema, "{prefix}");
        assert_eq!(error.path, at, "{prefix}");
        assert!(error.detail.contains(detail), "{prefix}: {error}");
    }
}

#[test]
fn the_two_signatures_of_a_general_token_come_from_the_one_entry_that_covers_the_list() {
    let other_ml = Signer::ml_dsa("status/other-ml-dsa-65");
    let bed = Bed::with_bundle(|payload| {
        payload["status_list_issuers"]
            .as_array_mut()
            .expect("issuers")
            .push(json!({
                "iss": "https://status.other.example",
                "uri_prefix": "https://other.example/lists/",
                "keys": [other_ml.entry(BUNDLE_IAT - 86_400, BUNDLE_IAT + 365 * 86_400)]
            }));
    });
    let mixed = bed.token(VALID).general(&bed.status[0], &other_ml);
    let report = bed.run(&mixed, &options());
    assert_rejected(
        &report,
        &format!("signature 1 (ML-DSA-65): the kid {} {NO_KEY}", other_ml.kid),
    );
    assert_rejected_alone(
        &bed.alone(&mixed, Some(IDX), &options()),
        &format!("signature 1 (ML-DSA-65): the kid {} {NO_KEY}", other_ml.kid),
    );
    assert_eq!(
        bed.run(&bed.general(&bed.token(VALID)), &options()).result,
        Result3::Valid
    );
}

#[test]
fn a_kid_that_names_another_entry_does_not_borrow_its_key() {
    let other = Signer::es256("status/other");
    let bed = Bed::with_bundle(|payload| {
        payload["status_list_issuers"]
            .as_array_mut()
            .expect("issuers")
            .push(json!({
                "iss": "https://status.other.example",
                "uri_prefix": "https://other.example/lists/",
                "keys": [other.entry(BUNDLE_IAT - 86_400, BUNDLE_IAT + 365 * 86_400)]
            }));
    });
    let token = bed.token(VALID);
    let signed_by_status_with_the_kid_of_the_other =
        token.compact_with(&Signing::honest(&bed.status[0]).kid(&other.kid));
    assert_rejected(
        &bed.run(&signed_by_status_with_the_kid_of_the_other, &options()),
        NO_KEY,
    );
    let signed_by_the_other_with_the_kid_of_status =
        token.compact_with(&Signing::honest(&other).kid(&bed.status[0].kid));
    assert_rejected(
        &bed.run(&signed_by_the_other_with_the_kid_of_status, &options()),
        NOT_VERIFY_0,
    );
    let general = token.general_with(
        &Signing::honest(&bed.status[0]),
        &Signing::honest(&bed.status[1]).kid(&other.kid),
    );
    assert_rejected(
        &bed.run(&general, &options()),
        &format!("signature 1 (ML-DSA-65): the kid {} {NO_KEY}", other.kid),
    );
}

#[test]
fn the_algorithm_of_the_key_must_be_the_algorithm_of_the_signature() {
    let bed = Bed::new();
    let token = bed.token(VALID);
    let es256_header_with_the_kid_of_the_ml_dsa_key =
        token.compact_with(&Signing::honest(&bed.status[0]).kid(&bed.status[1].kid));
    assert_rejected(
        &bed.run(&es256_header_with_the_kid_of_the_ml_dsa_key, &options()),
        "signature 0: the algorithm of the key",
    );
    let general = token.general_with(
        &Signing::honest(&bed.status[0]),
        &Signing::honest(&bed.status[1]).kid(&bed.status[0].kid),
    );
    assert_rejected(
        &bed.run(&general, &options()),
        "signature 1: the algorithm of the key is not ML-DSA-65",
    );
}

#[test]
fn a_revoked_status_key_never_signs_an_acceptable_list() {
    for revoked_at in [
        LIST_IAT - 1,
        LIST_IAT,
        LIST_IAT + 1,
        LIST_IAT + 1_000_000,
        MAX_INT,
    ] {
        for index in 0..2 {
            let bed = Bed::with_bundle(|payload| {
                payload["status_list_issuers"][0]["keys"][index]["revoked_at"] = revoked_at.into();
            });
            for historical in [false, true] {
                let mut opts = options();
                opts.historical = historical;
                let report = bed.run(&bed.general(&bed.token(VALID)), &opts);
                assert_rejected(&report, &format!("signature {index}: the key is revoked"));
            }
        }
        let bed = Bed::with_bundle(|payload| {
            payload["status_list_issuers"][0]["keys"][0]["revoked_at"] = revoked_at.into();
        });
        let report = bed.run(&bed.compact(&bed.token(VALID)), &options());
        assert_rejected(&report, "signature 0: the key is revoked");
    }
}

#[test]
fn a_status_key_outside_its_window_at_the_iat_of_the_token_is_refused() {
    for index in 0..2 {
        for (member, value, accepted) in [
            ("nbf", LIST_IAT + 1, false),
            ("nbf", LIST_IAT, true),
            ("exp", LIST_IAT - 1, false),
            ("exp", LIST_IAT, true),
        ] {
            let bed = Bed::with_bundle(|payload| {
                payload["status_list_issuers"][0]["keys"][index][member] = value.into();
            });
            let report = bed.run(&bed.general(&bed.token(VALID)), &options());
            if accepted {
                assert_eq!(report.result, Result3::Valid, "{member} {value} {index}");
            } else {
                assert_rejected(
                    &report,
                    &format!("signature {index}: the key is not valid at the iat of the token"),
                );
            }
        }
    }
}

#[test]
fn a_sub_that_is_not_the_uri_of_the_receipt_byte_for_byte_is_refused() {
    let bed = Bed::new();
    for sub in [
        format!("{URI}/"),
        URI.replace("status.glemo.io", "Status.glemo.io"),
        URI.replace("receipts", "Receipts"),
        format!("{URI}?x=1"),
        format!("{URI}#"),
        URI.trim_end_matches('7').to_owned(),
        "https://status.glemo.io/receipts/2026-11/08".to_owned(),
        format!(" {URI}"),
    ] {
        let token = bed.token(VALID).sub(&sub);
        for bytes in [bed.general(&token), bed.compact(&token)] {
            assert_rejected(&bed.run(&bytes, &options()), SUB);
        }
    }
    let report = bed.run(&bed.general(&bed.token(VALID)), &options());
    assert_eq!(report.result, Result3::Valid);
}

#[test]
fn a_token_issued_in_the_future_beyond_the_skew_is_refused() {
    let bed = Bed::new();
    for (skew, now) in [(300_u32, NOW), (0, NOW), (1, NOW), (3600, NOW)] {
        let limit = now + u64::from(skew);
        let mut opts = at(now);
        opts.max_skew = skew;
        let report = bed.run(
            &bed.general(&bed.token(VALID).iat(limit).exp(limit + LIFETIME)),
            &opts,
        );
        assert_eq!(
            report.result,
            Result3::Valid,
            "skew {skew}: {:?}",
            report.checks
        );
        assert_status(&report, StatusState::Valid, Some(limit));
        let report = bed.run(
            &bed.general(&bed.token(VALID).iat(limit + 1).exp(limit + 1 + LIFETIME)),
            &opts,
        );
        assert_rejected(&report, FUTURE);
    }
}

#[test]
fn the_age_of_the_list_is_stale_one_second_after_the_ttl() {
    let bed = Bed::new();
    let token = bed.general(&bed.token(VALID));
    let report = bed.run(&token, &at(LIST_IAT + TTL));
    assert_valid_with(&report, &[Code::InclusionUnknown]);
    assert!(!ids(&report).contains(&"status_freshness"));
    let report = bed.run(&token, &at(LIST_IAT + TTL + 1));
    assert_valid_with(&report, &[Code::StatusStale, Code::InclusionUnknown]);
    assert_eq!(
        tail(&report)[..3],
        ["status_token", "status_freshness", "status"]
    );
    let freshness = check(&report, "status_freshness");
    assert_eq!(
        (freshness.status, freshness.code),
        (CheckStatus::Warn, Some(Code::StatusStale))
    );
    assert!(
        freshness
            .detail
            .contains("the ttl of the token allows 3600"),
        "{}",
        freshness.detail
    );
    assert!(
        freshness.detail.contains("3601 seconds old"),
        "{}",
        freshness.detail
    );
    assert_eq!(check(&report, "status").status, CheckStatus::Pass);
    assert_status(&report, StatusState::Valid, Some(LIST_IAT));
}

#[test]
fn a_stale_list_still_reports_the_state_it_holds() {
    let bed = Bed::new();
    for (value, state, code, _) in FATAL {
        let report = bed.run(&bed.general(&bed.token(value)), &at(LIST_IAT + TTL + 1));
        assert_eq!(failing(&report), [("status", code)]);
        assert_eq!(check(&report, "status_freshness").status, CheckStatus::Warn);
        assert_status(&report, state, Some(LIST_IAT));
    }
}

#[test]
fn the_option_status_max_age_rules_over_the_ttl() {
    let bed = Bed::new();
    let cases = [
        (Some(TTL), Some(100), 100, false),
        (Some(TTL), Some(100), 101, true),
        (Some(100), Some(TTL), 101, false),
        (Some(100), Some(TTL), TTL, false),
        (Some(100), Some(TTL), TTL + 1, true),
        (None, Some(100), 100, false),
        (None, Some(100), 101, true),
        (Some(TTL), Some(0), 0, false),
        (Some(TTL), Some(0), 1, true),
        (None, None, 0, false),
        (None, None, 86_000, false),
        (Some(TTL), None, TTL, false),
        (Some(TTL), None, TTL + 1, true),
    ];
    for (ttl, max_age, age, stale) in cases {
        let token = bed.general(&bed.token(VALID).ttl(ttl));
        let mut opts = at(LIST_IAT + age);
        opts.status_max_age = max_age;
        let report = bed.run(&token, &opts);
        assert_eq!(
            ids(&report).contains(&"status_freshness"),
            stale,
            "ttl {ttl:?} max_age {max_age:?} age {age}"
        );
        assert_eq!(report.result, Result3::Valid, "{:?}", report.checks);
        if stale && max_age.is_some() {
            let detail = &check(&report, "status_freshness").detail;
            assert!(detail.contains("status_max_age allows"), "{detail}");
            assert!(!detail.contains("ttl"), "{detail}");
        }
    }
}

#[test]
fn a_list_without_ttl_and_without_the_option_is_never_stale_until_it_expires() {
    let bed = Bed::new();
    let token = bed.general(&bed.token(VALID).ttl(None));
    let last_fresh = LIST_EXP + SKEW;
    let report = bed.run(&token, &at(last_fresh));
    assert_valid_with(&report, &[Code::InclusionUnknown]);
    assert_status(&report, StatusState::Valid, Some(LIST_IAT));
    let report = bed.run(&token, &at(last_fresh + 1));
    assert_eq!(
        status_checks(&report)[1].1,
        CheckStatus::Warn,
        "{:?}",
        report.checks
    );
}

#[test]
fn an_expired_list_has_no_state_in_operational_mode() {
    let bed = Bed::new();
    let token = bed.general(&bed.token(INVALID).ttl(None));
    let tokens = [
        bed.general(&bed.token(VALID).ttl(None)),
        bed.compact(&bed.token(VALID).ttl(None)),
    ];
    for token in tokens {
        let report = bed.run(&token, &at(LIST_EXP + SKEW + 1));
        assert_valid_with(
            &report,
            &if token.first() == Some(&b'{') {
                vec![
                    Code::StatusStale,
                    Code::StatusUnknown,
                    Code::InclusionUnknown,
                ]
            } else {
                vec![
                    Code::StatusClassicalOnly,
                    Code::StatusStale,
                    Code::StatusUnknown,
                    Code::InclusionUnknown,
                ]
            },
        );
        let freshness = check(&report, "status_freshness");
        assert!(freshness.detail.contains("expired"), "{}", freshness.detail);
        let state = check(&report, "status");
        assert_eq!(
            (state.status, state.code),
            (CheckStatus::Skipped, Some(Code::StatusUnknown))
        );
        assert!(state.detail.contains("expired"), "{}", state.detail);
        assert_status(&report, StatusState::Unknown, None);
        let mut required = at(LIST_EXP + SKEW + 1);
        required.require_status = true;
        let report = bed.run(&token, &required);
        assert_eq!(report.result, Result3::Indeterminate);
        assert_eq!(report.exit_code(), 2);
        assert!(failing(&report).is_empty());
    }
    let report = bed.run(&token, &at(LIST_EXP + SKEW));
    assert_eq!(failing(&report), [("status", Code::StatusInvalid)]);
}

#[test]
fn the_skew_decides_the_edge_of_expiry() {
    let bed = Bed::new();
    let token = bed.general(&bed.token(VALID).ttl(None));
    for skew in [0_u32, 1, 300, 3600] {
        let mut opts = at(LIST_EXP + u64::from(skew));
        opts.max_skew = skew;
        let report = bed.run(&token, &opts);
        assert_valid_with(&report, &[Code::InclusionUnknown]);
        opts.now += 1;
        let report = bed.run(&token, &opts);
        assert_eq!(
            report.warnings(),
            [
                Code::StatusStale,
                Code::StatusUnknown,
                Code::InclusionUnknown
            ],
            "skew {skew}"
        );
    }
}

#[test]
fn an_expired_list_that_marks_invalid_or_consumed_still_fails_in_both_modes() {
    let bed = Bed::new();
    for historical in [false, true] {
        for (value, state, code, name) in [FATAL[0], FATAL[2]] {
            let mut opts = at(LIST_EXP + SKEW + 1);
            opts.historical = historical;
            let report = bed.run(&bed.general(&bed.token(value).ttl(None)), &opts);
            assert_eq!(report.result, Result3::Invalid, "{name} {historical}");
            assert_eq!(failing(&report), [("status", code)], "{name} {historical}");
            assert_eq!(check(&report, "status_freshness").status, CheckStatus::Warn);
            assert_status(&report, state, Some(LIST_IAT));
        }
    }
}

#[test]
fn an_expired_list_that_marks_suspended_is_unknown_even_with_accept_suspended() {
    let bed = Bed::new();
    for accept in [false, true] {
        let mut opts = at(LIST_EXP + SKEW + 1);
        opts.accept_suspended = accept;
        let report = bed.run(&bed.general(&bed.token(SUSPENDED).ttl(None)), &opts);
        assert_valid_with(
            &report,
            &[
                Code::StatusStale,
                Code::StatusUnknown,
                Code::InclusionUnknown,
            ],
        );
        assert_status(&report, StatusState::Unknown, None);
        opts.require_status = true;
        let report = bed.run(&bed.general(&bed.token(SUSPENDED).ttl(None)), &opts);
        assert_eq!(report.result, Result3::Indeterminate);
    }
}

#[test]
fn an_expired_list_is_used_in_historical_mode_for_each_of_the_four_states() {
    let bed = Bed::new();
    let now = LIST_EXP + SKEW + 1;
    let mut opts = at(now);
    opts.historical = true;
    let report = bed.run(&bed.general(&bed.token(VALID).ttl(None)), &opts);
    assert_valid_with(&report, &[Code::StatusStale, Code::InclusionUnknown]);
    assert_status(&report, StatusState::Valid, Some(LIST_IAT));
    assert_eq!(check(&report, "status").status, CheckStatus::Pass);
    assert_eq!(
        check(&report, "status_freshness").code,
        Some(Code::StatusStale)
    );
    for (value, state, code, name) in FATAL {
        let report = bed.run(&bed.general(&bed.token(value).ttl(None)), &opts);
        assert_eq!(failing(&report), [("status", code)], "{name}");
        assert_status(&report, state, Some(LIST_IAT));
    }
    opts.accept_suspended = true;
    let report = bed.run(&bed.general(&bed.token(SUSPENDED).ttl(None)), &opts);
    assert_valid_with(
        &report,
        &[
            Code::StatusStale,
            Code::StatusSuspendedAccepted,
            Code::InclusionUnknown,
        ],
    );
    assert_status(&report, StatusState::Suspended, Some(LIST_IAT));
}

#[test]
fn a_list_older_than_the_receipt_says_nothing_about_it_whatever_the_entry_reads() {
    let bed = Bed::new();
    let edge = RECEIPT_IAT - SKEW;
    for value in [VALID, INVALID, SUSPENDED, CONSUMED] {
        let older = bed.general(&bed.token(value).iat(edge - 1).exp(edge - 1 + LIFETIME));
        let report = bed.run(&older, &options());
        assert_valid_with(&report, &[Code::StatusUnknown, Code::InclusionUnknown]);
        let state = check(&report, "status");
        assert_eq!(
            (state.status, state.code),
            (CheckStatus::Skipped, Some(Code::StatusUnknown))
        );
        assert!(
            state.detail.contains("before the receipt"),
            "{}",
            state.detail
        );
        assert_status(&report, StatusState::Unknown, None);
        let mut required = options();
        required.require_status = true;
        assert_eq!(bed.run(&older, &required).result, Result3::Indeterminate);
        let exactly = bed.general(&bed.token(value).iat(edge).exp(edge + LIFETIME));
        let report = bed.run(&exactly, &options());
        assert_status_read(&report, value);
    }
    let mut strict = options();
    strict.max_skew = 0;
    let older = bed.general(
        &bed.token(VALID)
            .iat(RECEIPT_IAT - 1)
            .exp(RECEIPT_IAT - 1 + LIFETIME),
    );
    assert_eq!(
        check(&bed.run(&older, &strict), "status").code,
        Some(Code::StatusUnknown)
    );
    let same = bed.general(
        &bed.token(VALID)
            .iat(RECEIPT_IAT)
            .exp(RECEIPT_IAT + LIFETIME),
    );
    assert_eq!(
        check(&bed.run(&same, &strict), "status").status,
        CheckStatus::Pass
    );
}

fn assert_status_read(report: &Report, value: u8) {
    let status = report.status.as_ref().expect("a status object");
    let expected = [
        StatusState::Valid,
        StatusState::Invalid,
        StatusState::Suspended,
        StatusState::Consumed,
    ][usize::from(value)];
    assert_eq!(status.state, expected);
    assert!(status.as_of.is_some());
}

#[test]
fn a_list_older_than_the_receipt_is_unknown_even_when_it_has_expired() {
    let bed = Bed::new();
    let edge = RECEIPT_IAT - SKEW - 1;
    let token = bed.general(&bed.token(INVALID).ttl(None).iat(edge).exp(edge + LIFETIME));
    let report = bed.run(&token, &at(edge + LIFETIME + SKEW + 1));
    assert_valid_with(
        &report,
        &[
            Code::StatusStale,
            Code::StatusUnknown,
            Code::InclusionUnknown,
        ],
    );
    assert_status(&report, StatusState::Unknown, None);
}

#[test]
fn require_status_has_the_same_meaning_for_every_outcome() {
    let bed = Bed::new();
    let mut required = options();
    required.require_status = true;
    let valid = bed.run(&bed.general(&bed.token(VALID)), &required);
    assert_eq!(valid.result, Result3::Valid, "{:?}", valid.checks);
    let bad = bed.run(&bed.general(&bed.token(INVALID)), &required);
    assert_eq!(bad.result, Result3::Invalid);
    let broken = bed.run(&corrupt(&bed.general(&bed.token(VALID)), 0), &required);
    assert_eq!(broken.result, Result3::Invalid);
    let mut accepting = required.clone();
    accepting.accept_suspended = true;
    let suspended = bed.run(&bed.general(&bed.token(SUSPENDED)), &accepting);
    assert_eq!(suspended.result, Result3::Valid);
    let none = bed.run_with(&bed.receipt(IDX), None, &required);
    assert_eq!(none.result, Result3::Indeterminate);
    assert_eq!(none.exit_code(), 2);
    let missing = bed.run_with(&bed.receipt(IDX), None, &options());
    assert_eq!(missing.result, Result3::Valid);
}

#[test]
fn a_receipt_that_fails_before_step_10_does_not_evaluate_the_list() {
    let bed = Bed::new();
    let garbage: &[u8] = b"not a token";
    let tampered = {
        let mut object: Value = serde_json::from_slice(&bed.receipt(IDX)).expect("a receipt");
        let signature = b64_decode(object["signatures"][0]["signature"].as_str().expect("sig"));
        let mut changed = signature;
        changed[0] ^= 1;
        object["signatures"][0]["signature"] = b64(&changed).into();
        serde_json::to_vec(&object).expect("JSON")
    };
    let report = bed.run_with(&tampered, Some(garbage), &options());
    assert_eq!(report.result, Result3::Invalid);
    assert_eq!(failing(&report), [("signature.0", Code::SigInvalid)]);
    assert!(!ids(&report).iter().any(|id| id.starts_with("status")));
    let expired = bed.run_with(
        &bed.receipt(IDX),
        Some(garbage),
        &at(1_796_126_400 + SKEW + 1),
    );
    assert_eq!(failing(&expired), [("time", Code::TimeExp)]);
    assert!(!ids(&expired).iter().any(|id| id.starts_with("status")));
    let holder = Signer::es256("holder/key-binding");
    let bound = bed.signed(|claims| claims["cnf"] = json!({"jkt": holder.kid}));
    let report = bed.run_with(&bound, Some(garbage), &options());
    assert_eq!(failing(&report), [("key_binding", Code::KbRequired)]);
    assert!(!ids(&report).iter().any(|id| id.starts_with("status")));
}

#[test]
fn a_failure_of_step_10_runs_no_later_step_and_keeps_steps_1_to_9() {
    let bed = Bed::new();
    let without = bed.run_with(&bed.receipt(IDX), None, &options());
    let before: Vec<&str> = {
        let all = ids(&without);
        let upto = all
            .iter()
            .position(|id| *id == "key_binding")
            .expect("step 9");
        all[..=upto].to_vec()
    };
    let later = [
        "inclusion",
        "attestations",
        "policy_document",
        "nullifiers",
        "prev",
    ];
    let failures = [
        corrupt(&bed.general(&bed.token(VALID)), 1),
        bed.general(&bed.token(VALID).sub("https://status.glemo.io/other")),
        bed.general(&bed.token(INVALID)),
        bed.general(&bed.token(CONSUMED)),
        bed.general(&bed.token(SUSPENDED)),
    ];
    for token in failures {
        let report = bed.run(&token, &options());
        assert_eq!(report.result, Result3::Invalid);
        let all = ids(&report);
        assert_eq!(all[..before.len()], before[..]);
        assert!(
            all[before.len()..]
                .iter()
                .all(|id| id.starts_with("status")),
            "{all:?}"
        );
        assert!(!all.iter().any(|id| later.contains(id)), "{all:?}");
        assert!(report.transparency.is_none());
        for step in &report.checks[..before.len()] {
            assert_ne!(step.status, CheckStatus::Fail);
        }
    }
}

#[test]
fn without_a_list_the_report_is_what_it_was() {
    let bed = pinned("TV-R/R-001");
    let receipt = input("TV-R/R-001", "receipt.json");
    let report = verify_receipt(&receipt, &Inputs::new(&bed), &at(1_793_534_520));
    let frozen = fs::read_to_string(
        PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("../../vectors/TV-R/R-001/expected/report.json"),
    )
    .expect("the frozen report");
    assert_eq!(report.to_json(), frozen.trim_end());
    let mut required = at(1_793_534_520);
    required.require_status = true;
    let report = verify_receipt(&receipt, &Inputs::new(&bed), &required);
    assert_eq!(report.result, Result3::Indeterminate);
    assert_eq!(
        status_checks(&report),
        [(
            "status",
            CheckStatus::Skipped,
            Some(Code::StatusUnknown),
            "no status list was given, so the current state is unknown"
        )]
    );
    assert!(report.to_json().contains(
        "\"status\":{\"state\":\"unknown\",\"as_of\":null,\"uri\":\"https://status.glemo.io/receipts/2026-11/07\",\"idx\":184234}"
    ));
}

#[test]
fn an_authorization_receipt_that_reads_consumed_fails() {
    let dir = "fixtures/authorization-receipt-with-mandate";
    let bundle = pinned(dir);
    let receipt = input(dir, "receipt.json");
    let object: Value = serde_json::from_slice(&receipt).expect("a receipt");
    let claims: Value =
        serde_json::from_slice(&b64_decode(object["payload"].as_str().expect("payload")))
            .expect("claims");
    assert_eq!(claims["kind"], "authorization");
    let idx = claims["status"]["status_list"]["idx"]
        .as_u64()
        .expect("idx");
    let uri = claims["status"]["status_list"]["uri"]
        .as_str()
        .expect("uri");
    let signers = [
        Signer::es256("status/es256"),
        Signer::ml_dsa("status/ml-dsa-65"),
    ];
    let run = |value: u8| {
        let token = Token::new(uri, LIST_IAT).with(idx, value);
        let bytes = token.general(&signers[0], &signers[1]);
        let mut inputs = Inputs::new(&bundle);
        inputs.status_list_token = Some(&bytes);
        verify_receipt(&receipt, &inputs, &at(1_793_534_520))
    };
    let consumed = run(CONSUMED);
    assert_eq!(consumed.result, Result3::Invalid);
    assert_eq!(failing(&consumed), [("status", Code::StatusConsumed)]);
    assert_eq!(
        consumed.status.as_ref().expect("status").state,
        StatusState::Consumed
    );
    let valid = run(VALID);
    assert_eq!(valid.result, Result3::Valid, "{:?}", valid.checks);
    assert_eq!(valid.status.as_ref().expect("status").as_of, Some(LIST_IAT));
}

#[test]
fn the_report_json_names_each_state_with_its_date_in_a_fixed_key_order() {
    let bed = Bed::new();
    let mut accepting = options();
    accepting.accept_suspended = true;
    for (value, name) in [
        (VALID, "valid"),
        (INVALID, "invalid"),
        (SUSPENDED, "suspended"),
        (CONSUMED, "consumed"),
    ] {
        let json = bed
            .run(&bed.general(&bed.token(value)), &accepting)
            .to_json();
        let status = format!(
            "\"status\":{{\"state\":\"{name}\",\"as_of\":{LIST_IAT},\"uri\":\"{URI}\",\"idx\":{IDX}}}"
        );
        assert!(json.contains(&status), "{name}: {json}");
        let position = |text: &str| {
            let at = if text == "\"profile\":" {
                json.rfind(text)
            } else {
                json.find(text)
            };
            at.unwrap_or_else(|| panic!("{text} in {json}"))
        };
        assert!(position("{\"result\":") < position("\"checks\":["));
        assert!(position("\"checks\":[") < position("\"asserted_by\":"));
        assert!(position("\"asserted_by\":") < position("\"claims\":"));
        assert!(position("\"claims\":") < position("\"status\":{"));
        assert!(position("\"status\":{") < position("\"transparency\":"));
        assert!(position("\"transparency\":") < position("\"profile\":"));
    }
    let rejected = bed.run(&corrupt(&bed.general(&bed.token(VALID)), 0), &options());
    assert!(rejected.to_json().contains("\"status\":null"));
    let unknown = bed.run(
        &bed.general(&bed.token(VALID).ttl(None)),
        &at(LIST_EXP + SKEW + 1),
    );
    assert!(unknown.to_json().contains(&format!(
        "\"status\":{{\"state\":\"unknown\",\"as_of\":null,\"uri\":\"{URI}\",\"idx\":{IDX}}}"
    )));
    for (state, name) in [
        (StatusState::Valid, "valid"),
        (StatusState::Invalid, "invalid"),
        (StatusState::Suspended, "suspended"),
        (StatusState::Consumed, "consumed"),
        (StatusState::Unknown, "unknown"),
    ] {
        assert_eq!(state.as_str(), name);
    }
}

#[test]
fn the_standalone_check_gives_the_verdict_that_step_10_gives_on_the_token() {
    let bed = Bed::new();
    let mut accepting = options();
    accepting.accept_suspended = true;
    let mut max_age = options();
    max_age.status_max_age = Some(30);
    let mut historical = at(LIST_EXP + SKEW + 1);
    historical.historical = true;
    let mut skewless = options();
    skewless.max_skew = 0;
    let long = bed.token(VALID).ttl(None);
    let scenarios: Vec<(Vec<u8>, VerifyOptions)> = vec![
        (bed.general(&bed.token(VALID)), options()),
        (bed.compact(&bed.token(VALID)), options()),
        (bed.general(&bed.token(INVALID)), options()),
        (bed.compact(&bed.token(CONSUMED)), options()),
        (bed.general(&bed.token(SUSPENDED)), options()),
        (bed.general(&bed.token(SUSPENDED)), accepting),
        (bed.general(&bed.token(VALID)), max_age),
        (bed.general(&bed.token(VALID)), at(LIST_IAT + TTL + 1)),
        (bed.general(&long), at(LIST_EXP + SKEW + 1)),
        (
            bed.general(&bed.token(INVALID).ttl(None)),
            at(LIST_EXP + SKEW + 1),
        ),
        (
            bed.general(&bed.token(SUSPENDED).ttl(None)),
            at(LIST_EXP + SKEW + 1),
        ),
        (bed.general(&bed.token(INVALID).ttl(None)), historical),
        (corrupt(&bed.general(&bed.token(VALID)), 0), options()),
        (corrupt(&bed.general(&bed.token(VALID)), 1), options()),
        (
            bed.compact(&bed.token(VALID).iat(NOW + SKEW + 1)),
            options(),
        ),
        (bed.general(&bed.token(VALID).iat(NOW + SKEW)), options()),
        (bed.general(&bed.token(VALID).iat(NOW + 1)), skewless),
        (bed.compact(&bed.token(VALID).entries(4)), options()),
        (b"not a token".to_vec(), options()),
        (
            bed.token(VALID).compact(&Signer::es256("issuer/es256")),
            options(),
        ),
    ];
    for (index, (token, opts)) in scenarios.iter().enumerate() {
        let by_step = bed.run(token, opts);
        let alone = bed.alone(token, Some(IDX), opts);
        assert_eq!(
            status_checks(&alone),
            status_checks(&by_step),
            "scenario {index}"
        );
        assert_eq!(alone.status, by_step.status, "scenario {index}");
    }
}

#[test]
fn the_standalone_check_without_an_index_checks_the_token_only() {
    let bed = Bed::new();
    let report = bed.alone(&bed.general(&bed.token(INVALID)), None, &options());
    assert_eq!(report.result, Result3::Valid, "{:?}", report.checks);
    assert_eq!(ids(&report), ["trust_bundle", "status_token"]);
    assert_eq!(check(&report, "status_token").status, CheckStatus::Pass);
    let status = report.status.as_ref().expect("the list is named");
    assert_eq!(
        (status.state, status.as_of, status.uri.as_str(), status.idx),
        (StatusState::Unknown, None, URI, None),
        "the list is named, no entry is read, so a list that marks the entry INVALID gives no state"
    );
    assert!(
        report.to_json().contains(&format!(
            "\"status\":{{\"state\":\"unknown\",\"as_of\":null,\"uri\":\"{URI}\",\"idx\":null}}"
        )),
        "{}",
        report.to_json()
    );
    assert!(
        report.claims.is_none() && report.asserted_by.is_none() && report.transparency.is_none()
    );
    assert_eq!(report.profile, "glemo-receipt/1.0");
    assert_eq!(report.exit_code(), 0);
    let expired = bed.alone(
        &bed.general(&bed.token(VALID).ttl(None)),
        None,
        &at(LIST_EXP + SKEW + 1),
    );
    assert_eq!(expired.result, Result3::Valid);
    assert_eq!(
        ids(&expired),
        ["trust_bundle", "status_token", "status_freshness"]
    );
    assert_eq!(expired.warnings(), [Code::StatusStale]);
    let status = expired.status.as_ref().expect("the list is named");
    assert_eq!(
        (status.state, status.as_of, status.uri.as_str(), status.idx),
        (StatusState::Unknown, None, URI, None)
    );
    let compact = bed.alone(&bed.compact(&bed.token(VALID)), None, &options());
    assert_eq!(compact.warnings(), [Code::StatusClassicalOnly]);
    assert_eq!(
        compact.status.as_ref().map(|status| status.uri.as_str()),
        Some(URI)
    );
    let broken = bed.alone(
        &corrupt(&bed.general(&bed.token(VALID)), 1),
        None,
        &options(),
    );
    assert_eq!(broken.result, Result3::Invalid);
    assert_eq!(failing(&broken), [("status_token", Code::StatusToken)]);
    assert!(broken.status.is_none());
    let mut required = options();
    required.require_status = true;
    let report = bed.alone(&bed.general(&bed.token(VALID)), None, &required);
    assert_eq!(report.result, Result3::Indeterminate);
    assert_eq!(report.exit_code(), 2);
    assert_eq!(
        report
            .status
            .as_ref()
            .map(|status| (status.state, status.idx)),
        Some((StatusState::Unknown, None))
    );
}

#[test]
fn the_standalone_check_with_an_index_reports_the_state_and_the_sub_it_found() {
    let bed = Bed::new();
    let other = "https://status.glemo.io/receipts/2027-01/99";
    let token = bed.general(&bed.token(CONSUMED).sub(other));
    let report = bed.alone(&token, Some(IDX), &options());
    assert_eq!(report.result, Result3::Invalid);
    assert_eq!(failing(&report), [("status", Code::StatusConsumed)]);
    assert_eq!(ids(&report), ["trust_bundle", "status_token", "status"]);
    let status = report.status.as_ref().expect("a status object");
    assert_eq!(
        (status.state, status.as_of, status.uri.as_str(), status.idx),
        (StatusState::Consumed, Some(LIST_IAT), other, Some(IDX))
    );
    assert!(report.claims.is_none() && report.transparency.is_none());
    let valid = bed.alone(
        &bed.general(&bed.token(VALID).sub(other)),
        Some(IDX),
        &options(),
    );
    assert_eq!(valid.result, Result3::Valid);
    let status = valid.status.as_ref().expect("a status object");
    assert_eq!(
        (status.state, status.as_of),
        (StatusState::Valid, Some(LIST_IAT))
    );
    let foreign = bed.alone(
        &bed.general(&bed.token(VALID).sub("https://elsewhere.example/1")),
        Some(IDX),
        &options(),
    );
    assert_rejected_alone(&foreign, NO_KEY);
    for idx in [ENTRIES, MAX_INT, u64::MAX] {
        let report = bed.alone(&bed.general(&bed.token(VALID)), Some(idx), &options());
        assert_rejected_alone(&report, BEYOND);
    }
    let unknown = bed.alone(
        &bed.general(&bed.token(VALID).ttl(None)),
        Some(IDX),
        &at(LIST_EXP + SKEW + 1),
    );
    assert_eq!(unknown.result, Result3::Indeterminate);
    assert_eq!(unknown.exit_code(), 2);
    let status = unknown.status.as_ref().expect("the list is named");
    assert_eq!(
        (status.state, status.as_of, status.uri.as_str(), status.idx),
        (StatusState::Unknown, None, URI, Some(IDX)),
        "the list and the index are named although no state was read"
    );
    assert_eq!(check(&unknown, "status").code, Some(Code::StatusUnknown));
}

fn assert_rejected_alone(report: &Report, needle: &str) {
    assert_eq!(report.result, Result3::Invalid, "{:?}", report.checks);
    assert_eq!(failing(report), [("status_token", Code::StatusToken)]);
    assert!(
        report
            .checks
            .last()
            .expect("checks")
            .detail
            .contains(needle)
    );
    assert!(report.status.is_none());
    assert_eq!(report.exit_code(), 1);
}

#[test]
fn the_standalone_check_applies_the_clock_of_the_trust_bundle() {
    let bed = Bed::new();
    let token = bed.general(&bed.token(VALID));
    let late = bed.alone(&token, Some(IDX), &at(BUNDLE_IAT + 91 * 86_400));
    assert_eq!(late.result, Result3::Invalid);
    assert_eq!(failing(&late), [("trust_bundle", Code::TimeExp)]);
    assert_eq!(late.exit_code(), 4);
    assert_eq!(ids(&late), ["trust_bundle"]);
    let mut historical = at(BUNDLE_IAT + 91 * 86_400);
    historical.historical = true;
    let report = bed.alone(&token, Some(IDX), &historical);
    assert_eq!(
        check(&report, "trust_bundle").code,
        Some(Code::BundleExpired)
    );
    assert!(ids(&report).contains(&"status_token"));
    let early = bed.alone(&token, Some(IDX), &at(0));
    assert_eq!(failing(&early), [("trust_bundle", Code::TimeIatFuture)]);
    assert_eq!(early.exit_code(), 4);
}

/// What the clock says of a token, worked out with 128-bit integers so that nothing can overflow.
struct Oracle {
    future: bool,
    stale: bool,
    expired: bool,
}

fn oracle(
    now: u64,
    skew: u32,
    iat: u64,
    exp: u64,
    ttl: Option<u64>,
    max_age: Option<u64>,
) -> Oracle {
    let (now, skew, iat, exp) = (
        u128::from(now),
        u128::from(skew),
        u128::from(iat),
        u128::from(exp),
    );
    let age = now.saturating_sub(iat);
    let limit = max_age.or(ttl).map(u128::from);
    Oracle {
        future: iat > now + skew,
        stale: limit.is_some_and(|limit| age > limit),
        expired: now > exp + skew,
    }
}

#[test]
fn the_extremes_of_the_clock_and_of_the_claims_do_not_panic_and_follow_the_arithmetic() {
    let bed = Bed::wide();
    let ends = [
        (0, 1),
        (0, LIFETIME),
        (MAX_INT - LIFETIME, MAX_INT),
        (MAX_INT - 1, MAX_INT),
        (LIST_IAT, LIST_EXP),
    ];
    let clocks = [
        (NOW, false),
        (MAX_INT, true),
        (u64::MAX, true),
        (u64::MAX - 1, false),
    ];
    for (iat, exp) in ends {
        for ttl in [None, Some(1), Some(MAX_INT)] {
            let token = bed.general(&bed.token(VALID).iat(iat).exp(exp).ttl(ttl));
            for (now, historical) in clocks {
                for skew in [0_u32, 300, u32::MAX] {
                    for max_age in [None, Some(0), Some(MAX_INT), Some(u64::MAX)] {
                        let mut opts = at(now);
                        opts.max_skew = skew;
                        opts.historical = historical;
                        opts.status_max_age = max_age;
                        let report = bed.alone(&token, Some(IDX), &opts);
                        let expected = oracle(now, skew, iat, exp, ttl, max_age);
                        let note = format!(
                            "iat {iat} exp {exp} ttl {ttl:?} now {now} skew {skew} max_age {max_age:?}"
                        );
                        if check_trust_bundle_failed(&report) {
                            continue;
                        }
                        if expected.future {
                            assert_rejected_alone(&report, FUTURE);
                            continue;
                        }
                        assert_eq!(
                            ids(&report).contains(&"status_freshness"),
                            expected.stale || expected.expired,
                            "{note}"
                        );
                        let read = expected.expired && !historical;
                        let status = report.status.as_ref().expect("the list is named");
                        assert_eq!(status.state == StatusState::Unknown, read, "{note}");
                        assert_eq!(status.as_of.is_none(), read, "{note}");
                        assert_eq!(
                            (status.uri.as_str(), status.idx),
                            (URI, Some(IDX)),
                            "{note}"
                        );
                        assert_eq!(
                            report.result,
                            if read {
                                Result3::Indeterminate
                            } else {
                                Result3::Valid
                            },
                            "{note}"
                        );
                    }
                }
            }
        }
    }
}

fn check_trust_bundle_failed(report: &Report) -> bool {
    report
        .checks
        .iter()
        .any(|check| check.id == "trust_bundle" && check.status == CheckStatus::Fail)
}

#[test]
fn a_receipt_checked_at_the_end_of_the_clock_in_historical_mode_does_not_panic() {
    let bed = Bed::wide();
    for now in [MAX_INT, u64::MAX] {
        let mut opts = at(now);
        opts.historical = true;
        opts.max_skew = u32::MAX;
        opts.status_max_age = Some(u64::MAX);
        let token = bed.general(&bed.token(INVALID).ttl(Some(MAX_INT)));
        let report = bed.run(&token, &opts);
        assert_eq!(failing(&report), [("status", Code::StatusInvalid)]);
        let token = bed.general(&bed.token(VALID).iat(MAX_INT - 1).exp(MAX_INT));
        let report = bed.run(&token, &opts);
        assert_eq!(report.result, Result3::Valid, "{:?}", report.checks);
    }
}

#[test]
fn the_es256_half_of_a_dual_token_presented_as_a_compact_token_is_refused() {
    let bed = Bed::new();
    let general = bed.general(&bed.token(VALID));
    let object: Value = serde_json::from_slice(&general).expect("a token");
    let rewrapped = format!(
        "{}.{}.{}",
        object["signatures"][0]["protected"]
            .as_str()
            .expect("protected"),
        object["payload"].as_str().expect("payload"),
        object["signatures"][0]["signature"]
            .as_str()
            .expect("signature"),
    )
    .into_bytes();
    let report = bed.run(&rewrapped, &options());
    assert_rejected(&report, "declares a signature policy");
    assert!(
        !ids(&report).contains(&"status"),
        "no state is read from a downgraded token"
    );
    let alone = bed.alone(&rewrapped, Some(IDX), &options());
    assert_rejected_alone(&alone, "declares a signature policy");
    let genuine = bed.run(&bed.compact(&bed.token(VALID)), &options());
    assert_eq!(genuine.warnings()[0], Code::StatusClassicalOnly);
}

#[test]
fn the_list_is_inflated_only_after_every_signature_has_verified() {
    let bed = Bed::new();
    let bomb = b64(&compress_to_vec_zlib(&vec![0_u8; 4 << 20], 9));
    let token = bed.token(VALID).raw_list(&bomb);
    let general = bed.general(&token);
    let compact = bed.compact(&token);
    for bytes in [&general, &compact] {
        let report = bed.run(bytes, &options());
        assert_rejected(&report, "not a well-formed status list");
        assert!(
            report
                .checks
                .last()
                .expect("checks")
                .detail
                .contains("1 MiB")
        );
    }
    let stranger = Signer::es256("stranger/status");
    for (bytes, cause) in [
        (corrupt(&general, 0), NOT_VERIFY_0),
        (corrupt(&general, 1), NOT_VERIFY_1),
        (corrupt(&compact, 0), NOT_VERIFY_0),
        (token.compact(&stranger), NO_KEY),
    ] {
        for report in [
            bed.run(&bytes, &options()),
            bed.alone(&bytes, Some(IDX), &options()),
        ] {
            assert_rejected_alone(&report, cause);
            let detail = &report.checks.last().expect("checks").detail;
            assert!(
                !detail.contains("well-formed status list") && !detail.contains("1 MiB"),
                "the signature is what fails: {detail}"
            );
        }
    }
    let revoked = Bed::with_bundle(|payload| {
        payload["status_list_issuers"][0]["keys"][1]["revoked_at"] = LIST_IAT.into();
    });
    let report = revoked.run(&revoked.general(&token), &options());
    assert_rejected_alone(&report, "signature 1: the key is revoked");
}

#[test]
fn the_standalone_check_and_step_10_differ_only_in_the_result_of_a_state_that_was_not_read() {
    let bed = Bed::new();
    let expired = bed.general(&bed.token(VALID).ttl(None));
    let opts = at(LIST_EXP + SKEW + 1);
    let by_step = bed.run(&expired, &opts);
    let alone = bed.alone(&expired, Some(IDX), &opts);
    assert_eq!(status_checks(&alone), status_checks(&by_step));
    assert_eq!(by_step.result, Result3::Valid);
    assert_eq!(
        by_step.warnings()[..2],
        [Code::StatusStale, Code::StatusUnknown]
    );
    assert_eq!(alone.result, Result3::Indeterminate);
    assert_eq!(alone.exit_code(), 2);
    let mut required = opts.clone();
    required.require_status = true;
    assert_eq!(bed.run(&expired, &required).result, Result3::Indeterminate);
    assert_eq!(
        bed.alone(&expired, Some(IDX), &required).result,
        Result3::Indeterminate
    );
}
