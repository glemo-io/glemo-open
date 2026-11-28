//! Conformance vectors K-001 to K-007 of profile section 6.6: the acceptance of a trust bundle against the bundle
//! already held, with real ES256 and ML-DSA-65 signatures.
//!
//! The vectors live in `vectors/TV-K` and are read from disk. The emitter in `tools/glemo-vectors` generates them from
//! the fixed public seeds, and its tests check that what is committed is what it generates.

mod common;

use common::{b64, b64_decode};
use glemo_verify_core::trust::TrustBundle;
use std::fs;
use std::path::PathBuf;

fn root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../vectors/TV-K")
}

fn read(id: &str, path: &str) -> Option<String> {
    fs::read_to_string(root().join(id).join(path)).ok()
}

fn required(id: &str, path: &str) -> String {
    read(id, path).unwrap_or_else(|| panic!("{id}/{path} exists"))
}

fn run(id: &str) {
    let current = fs::read(root().join(id).join("input/current.json")).expect("current.json");
    let candidate = fs::read(root().join(id).join("input/candidate.json")).expect("candidate.json");
    let pin: [u8; 32] = b64_decode(required(id, "input/pin").trim())
        .try_into()
        .expect("a 32-byte pin");
    let options: serde_json::Value =
        serde_json::from_str(&required(id, "input/options.json")).expect("options.json is JSON");
    let now = options["now"].as_u64().expect("now");
    let historical = options["historical"].as_bool().expect("historical");

    let held = TrustBundle::from_anchor(&current, &pin).expect("the held bundle matches its pin");
    let result = TrustBundle::verify_chain(&candidate, Some(&held), now, historical);

    let exit_code = required(id, "expected/exit_code");
    match result {
        Ok(bundle) => {
            assert_eq!(exit_code.trim(), "0", "{id}");
            assert_eq!(
                b64(&bundle.payload_hash()),
                required(id, "expected/payload_hash").trim(),
                "{id}"
            );
            let expected: Vec<String> = read(id, "expected/warnings")
                .unwrap_or_default()
                .lines()
                .map(str::to_owned)
                .collect();
            let warnings: Vec<&str> = bundle.warnings().iter().map(|code| code.as_str()).collect();
            assert_eq!(warnings, expected, "{id}");
            assert!(read(id, "expected/error").is_none(), "{id}");
        }
        Err(error) => {
            assert_eq!(exit_code.trim(), "4", "{id}: {error}");
            assert_eq!(
                error.code.as_str(),
                required(id, "expected/error").trim(),
                "{id}: {error}"
            );
        }
    }
}

#[test]
fn k_001_valid_bundle() {
    run("K-001");
}

#[test]
fn k_002_signed_by_keys_that_are_not_root_keys() {
    run("K-002");
}

#[test]
fn k_003_lower_version() {
    run("K-003");
}

#[test]
fn k_004_expired_in_operational_mode() {
    run("K-004");
}

#[test]
fn k_005_expired_in_historical_mode() {
    run("K-005");
}

#[test]
fn k_006_key_alg_differs_from_the_header() {
    run("K-006");
}

#[test]
fn k_007_kid_is_not_the_thumbprint() {
    run("K-007");
}
