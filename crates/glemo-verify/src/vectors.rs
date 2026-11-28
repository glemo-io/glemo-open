//! The `vectors run` command: runs the conformance vectors and fails if any output differs from its frozen file.

use crate::cli::RunArgs;
use crate::corpus::{self, Kind, Vector};
use crate::output::{self, Failure, INVALID};
use crate::receipt::{self, Extras};
use crate::trust;
use core::fmt::Write as _;
use glemo_formats::json::{self, Value};
use glemo_formats::{base64url, jcs};
use glemo_verify_core::VerifyOptions;
use glemo_verify_core::trust::TrustBundle;

pub(crate) fn run(args: &RunArgs) -> Result<u8, Failure> {
    let vectors = match &args.corpus {
        Some(directory) => corpus::from_directory(directory)?,
        None => corpus::embedded(),
    };
    let filter = args.filter.as_deref().unwrap_or("*");
    let selected: Vec<&Vector> = vectors
        .iter()
        .filter(|vector| matches(filter, &vector.name))
        .collect();
    if selected.is_empty() {
        return Err(Failure::usage(format!("no vector matches {filter}")));
    }
    let mut out = String::new();
    let mut failed = 0_usize;
    for vector in &selected {
        match check(vector) {
            Ok(()) => {
                let _ = writeln!(out, "ok {}", vector.name);
            }
            Err(reason) => {
                failed += 1;
                let _ = writeln!(out, "FAIL {}: {reason}", vector.name);
            }
        }
    }
    let _ = writeln!(out, "{} passed, {failed} failed", selected.len() - failed);
    output::print(out.as_bytes())?;
    Ok(if failed == 0 { 0 } else { INVALID })
}

/// Whether `name` matches `pattern`, where `*` stands for any run of characters and `?` for one.
fn matches(pattern: &str, name: &str) -> bool {
    let pattern: Vec<char> = pattern.chars().collect();
    let name: Vec<char> = name.chars().collect();
    let (mut p, mut n) = (0, 0);
    let mut resume: Option<(usize, usize)> = None;
    while n < name.len() {
        match pattern.get(p) {
            Some('*') => {
                resume = Some((p, n));
                p += 1;
            }
            Some(&c) if c == '?' || c == name[n] => {
                p += 1;
                n += 1;
            }
            _ => match resume {
                Some((star, from)) => {
                    resume = Some((star, from + 1));
                    p = star + 1;
                    n = from + 1;
                }
                None => return false,
            },
        }
    }
    pattern[p..].iter().all(|&c| c == '*')
}

fn check(vector: &Vector) -> Result<(), String> {
    match vector.kind {
        Kind::Canonical => canonical(vector),
        Kind::TrustBundle => trust_bundle(vector),
        Kind::Receipt | Kind::Fixture => receipt(vector),
    }
}

fn file<'v>(vector: &'v Vector, path: &str) -> Result<&'v [u8], String> {
    vector
        .files
        .get(path)
        .map(Vec::as_slice)
        .ok_or_else(|| format!("{path} is missing"))
}

fn text<'v>(vector: &'v Vector, path: &str) -> Result<&'v str, String> {
    core::str::from_utf8(file(vector, path)?)
        .map(str::trim)
        .map_err(|_| format!("{path} is not UTF-8 text"))
}

fn member<'v>(value: &'v Value, name: &str) -> Option<&'v Value> {
    match value {
        Value::Object(members) => members.get(name),
        _ => None,
    }
}

fn options(vector: &Vector) -> Result<Value, String> {
    json::parse(file(vector, "input/options.json")?)
        .map_err(|error| format!("input/options.json is not JSON: {error}"))
}

fn number(options: &Value, name: &str) -> Option<u64> {
    match member(options, name) {
        Some(Value::Int(number)) => u64::try_from(number.get()).ok(),
        _ => None,
    }
}

fn flag(options: &Value, name: &str) -> bool {
    matches!(member(options, name), Some(Value::Bool(true)))
}

fn pin(vector: &Vector) -> Result<[u8; 32], String> {
    trust::parse_pin(text(vector, "input/pin")?).map(|pin| pin.0)
}

fn first_difference(actual: &[u8], expected: &[u8]) -> usize {
    actual
        .iter()
        .zip(expected)
        .position(|(left, right)| left != right)
        .unwrap_or_else(|| actual.len().min(expected.len()))
}

fn canonical(vector: &Vector) -> Result<(), String> {
    let payload = file(vector, "input/payload.json")?;
    if let Some(expected) = vector.files.get("expected/canonical.json") {
        let value = json::parse(payload)
            .map_err(|error| format!("the payload is rejected with {}", error.code()))?;
        let actual = jcs::to_vec(&value);
        if actual == *expected {
            return Ok(());
        }
        return Err(format!(
            "the canonical form differs from expected/canonical.json at byte {}",
            first_difference(&actual, expected)
        ));
    }
    let expected = text(vector, "expected/error")?;
    match jcs::parse_canonical(payload) {
        Ok(_) => Err(format!("the payload is accepted, expected {expected}")),
        Err(error) if error.code().as_str() == expected => Ok(()),
        Err(error) => Err(format!(
            "the payload is rejected with {}, expected {expected}",
            error.code()
        )),
    }
}

fn trust_bundle(vector: &Vector) -> Result<(), String> {
    let options = options(vector)?;
    let now = number(&options, "now").ok_or("input/options.json has no now")?;
    let historical = flag(&options, "historical");
    let result = trust::update(
        file(vector, "input/current.json")?,
        &pin(vector)?,
        file(vector, "input/candidate.json")?,
        now,
        historical,
    );
    let expected_exit = text(vector, "expected/exit_code")?;
    match result {
        Ok(bundle) => {
            if expected_exit != "0" {
                return Err(format!(
                    "the candidate is accepted, expected exit code {expected_exit}"
                ));
            }
            let hash = base64url::encode(&bundle.payload_hash());
            let expected_hash = text(vector, "expected/payload_hash")?;
            if hash != expected_hash {
                return Err(format!(
                    "the payload hash is {hash}, expected {expected_hash}"
                ));
            }
            let warnings: Vec<&str> = bundle.warnings().iter().map(|code| code.as_str()).collect();
            let expected: Vec<&str> = match vector.files.get("expected/warnings") {
                Some(bytes) => core::str::from_utf8(bytes)
                    .map_err(|_| "expected/warnings is not UTF-8 text".to_owned())?
                    .lines()
                    .collect(),
                None => Vec::new(),
            };
            if warnings != expected {
                return Err(format!(
                    "the warnings are {warnings:?}, expected {expected:?}"
                ));
            }
            Ok(())
        }
        Err(error) => {
            if expected_exit != "4" {
                return Err(format!(
                    "the candidate is rejected with {}, expected exit code {expected_exit}",
                    error.code
                ));
            }
            let expected = text(vector, "expected/error")?;
            if error.code.as_str() == expected {
                Ok(())
            } else {
                Err(format!(
                    "the candidate is rejected with {}, expected {expected}",
                    error.code
                ))
            }
        }
    }
}

fn receipt(vector: &Vector) -> Result<(), String> {
    let options = options(vector)?;
    let mut verify_options =
        VerifyOptions::new(number(&options, "now").ok_or("input/options.json has no now")?);
    if let Some(skew) = number(&options, "max_skew") {
        verify_options.max_skew =
            u32::try_from(skew).map_err(|_| "max_skew is too large".to_owned())?;
    }
    verify_options.historical = flag(&options, "historical");
    verify_options.strict_revocation = flag(&options, "strict_revocation");
    let bundle = TrustBundle::from_anchor(file(vector, "input/trust.json")?, &pin(vector)?)
        .map_err(|error| format!("the trust bundle is not accepted: {error}"))?;
    let extras = Extras {
        prev: vector.files.get("input/prev.json").cloned(),
        ..Extras::default()
    };
    let report = receipt::verify(
        file(vector, "input/receipt.json")?,
        &bundle,
        &extras,
        &verify_options,
    );

    let expected = file(vector, "expected/report.json")?;
    let actual = report.to_json();
    if actual.as_bytes() != expected {
        return Err(format!(
            "the report differs from expected/report.json at byte {}",
            first_difference(actual.as_bytes(), expected)
        ));
    }
    if vector.files.contains_key("expected/exit_code") {
        let expected_exit = text(vector, "expected/exit_code")?;
        if report.exit_code().to_string() != expected_exit {
            return Err(format!(
                "the exit code is {}, expected {expected_exit}",
                report.exit_code()
            ));
        }
    }
    Ok(())
}
