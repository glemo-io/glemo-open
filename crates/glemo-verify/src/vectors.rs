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

/// The results a vector of the manifest can expect.
const RESULTS: [&str; 4] = ["valid", "invalid", "indeterminate", "trust_error"];

/// A vector the manifest lists: its name, and the exit code it expects when it has one.
struct Listed {
    name: String,
    exit_code: Option<u64>,
    result: String,
}

/// The vectors of `MANIFEST.json` that have a directory, and the names of the deferred ones.
fn listed(manifest: &[u8]) -> Result<Vec<Listed>, Failure> {
    let invalid =
        |reason: &str| Failure::input(format!("MANIFEST.json is not a manifest: {reason}"));
    let value = json::parse(manifest).map_err(|error| invalid(&error.to_string()))?;
    let Some(Value::Array(entries)) = member(&value, "vectors") else {
        return Err(invalid("it has no vectors list"));
    };
    let mut listed = Vec::new();
    for entry in entries {
        let Some(Value::String(id)) = member(entry, "id") else {
            return Err(invalid("a vector has no id"));
        };
        if member(entry, "deferred").is_some() {
            continue;
        }
        let result = match member(entry, "result") {
            Some(Value::String(result)) if RESULTS.contains(&result.as_str()) => result.clone(),
            Some(Value::String(result)) => {
                return Err(invalid(&format!("{id} lists the unknown result {result}")));
            }
            _ => return Err(invalid(&format!("{id} lists no result"))),
        };
        listed.push(Listed {
            name: format!("TV-{id}"),
            exit_code: number(entry, "exit_code"),
            result,
        });
    }
    Ok(listed)
}

pub(crate) fn run(args: &RunArgs) -> Result<u8, Failure> {
    let corpus = match &args.corpus {
        Some(directory) => corpus::from_directory(directory)?,
        None => corpus::embedded(),
    };
    let listed = listed(&corpus.manifest)?;
    let filter = args.filter.as_deref().unwrap_or("*");
    let mut results: Vec<(String, Result<(), String>)> = Vec::new();
    for vector in corpus
        .vectors
        .iter()
        .filter(|vector| matches(filter, &vector.name))
    {
        let entry = listed.iter().find(|entry| entry.name == vector.name);
        let result = match (entry, vector.kind) {
            (None, Kind::Fixture) => check(vector, None),
            (None, _) => Err("not listed in MANIFEST.json".to_owned()),
            (Some(entry), _) => check(vector, Some(entry)),
        };
        results.push((vector.name.clone(), result));
    }
    for entry in &listed {
        let present = corpus
            .vectors
            .iter()
            .any(|vector| vector.name == entry.name);
        if !present && matches(filter, &entry.name) {
            results.push((entry.name.clone(), Err("not in the corpus".to_owned())));
        }
    }
    if results.is_empty() {
        return Err(Failure::usage(format!("no vector matches {filter}")));
    }
    results.sort_by(|left, right| left.0.cmp(&right.0));
    let mut out = String::new();
    let mut failed = 0_usize;
    let mut passed = 0_usize;
    for (name, result) in &results {
        match result {
            Ok(()) => {
                passed += 1;
                let _ = writeln!(out, "ok {name}");
            }
            Err(reason) => {
                failed += 1;
                let _ = writeln!(out, "FAIL {name}: {reason}");
            }
        }
    }
    let _ = writeln!(out, "{passed} passed, {failed} failed");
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
                p += 1;
                resume = Some((p, n));
            }
            Some(&c) if c == '?' || c == name[n] => {
                p += 1;
                n += 1;
            }
            _ => match resume {
                Some((after, from)) => {
                    let next = from + 1;
                    resume = Some((after, next));
                    p = after;
                    n = next;
                }
                None => return false,
            },
        }
    }
    pattern[p..].iter().all(|&c| c == '*')
}

fn check(vector: &Vector, listed: Option<&Listed>) -> Result<(), String> {
    if let Some(stray) = vector.strays.first() {
        return Err(stray.clone());
    }
    match vector.kind {
        Kind::Canonical => {
            known_files(vector, &["payload.json"], &["canonical.json", "error"])?;
            canonical(vector)
        }
        Kind::TrustBundle => {
            known_files(
                vector,
                &["current.json", "candidate.json", "pin", "options.json"],
                &["payload_hash", "warnings", "error", "exit_code"],
            )?;
            trust_bundle(vector, listed)
        }
        Kind::Receipt | Kind::Fixture => {
            known_files(
                vector,
                &[
                    "receipt.json",
                    "trust.json",
                    "pin",
                    "options.json",
                    "prev.json",
                    "status-list.json",
                    "status-list.jwt",
                ],
                &["report.json", "exit_code"],
            )?;
            receipt(vector, listed)
        }
    }
}

fn known_files(vector: &Vector, inputs: &[&str], expected: &[&str]) -> Result<(), String> {
    for path in vector.files.keys() {
        if let Some(name) = path.strip_prefix("input/") {
            if !inputs.contains(&name) {
                return Err(format!("unknown input file {name}"));
            }
        }
        if let Some(name) = path.strip_prefix("expected/") {
            if !expected.contains(&name) {
                return Err(format!("unknown expected file {name}"));
            }
        }
    }
    Ok(())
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

fn number(value: &Value, name: &str) -> Option<u64> {
    match member(value, name) {
        Some(Value::Int(number)) => u64::try_from(number.get()).ok(),
        _ => None,
    }
}

/// The options of a vector, which must be an object of the `known` names with values of the right type.
struct Options(Value);

impl Options {
    fn read(vector: &Vector, known: &[&str]) -> Result<Self, String> {
        let value = json::parse(file(vector, "input/options.json")?)
            .map_err(|error| format!("input/options.json is not JSON: {error}"))?;
        let Value::Object(members) = &value else {
            return Err("input/options.json is not an object".to_owned());
        };
        if let Some(name) = members.keys().find(|name| !known.contains(&name.as_str())) {
            return Err(format!("unknown option {name}"));
        }
        Ok(Self(value))
    }

    fn number(&self, name: &str) -> Result<Option<u64>, String> {
        match member(&self.0, name) {
            None => Ok(None),
            Some(_) => number(&self.0, name)
                .map(Some)
                .ok_or_else(|| format!("option {name} is not a natural number")),
        }
    }

    fn flag(&self, name: &str) -> Result<bool, String> {
        match member(&self.0, name) {
            None => Ok(false),
            Some(Value::Bool(flag)) => Ok(*flag),
            Some(_) => Err(format!("option {name} is not true or false")),
        }
    }

    fn text(&self, name: &str) -> Result<Option<String>, String> {
        match member(&self.0, name) {
            None => Ok(None),
            Some(Value::String(text)) => Ok(Some(text.clone())),
            Some(_) => Err(format!("option {name} is not text")),
        }
    }

    fn now(&self) -> Result<u64, String> {
        self.number("now")?
            .ok_or_else(|| "input/options.json has no now".to_owned())
    }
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

/// The exit code that `expected/exit_code` holds, which the manifest, when it lists one, must agree with.
fn expected_exit(
    vector: &Vector,
    listed: Option<&Listed>,
    required: bool,
) -> Result<Option<String>, String> {
    if !vector.files.contains_key("expected/exit_code") {
        return if required {
            Err("expected/exit_code is missing".to_owned())
        } else {
            Ok(None)
        };
    }
    let exit = text(vector, "expected/exit_code")?.to_owned();
    if let Some(manifest) = listed.and_then(|listed| listed.exit_code) {
        if exit != manifest.to_string() {
            return Err(format!(
                "expected/exit_code is {exit}, the manifest says {manifest}"
            ));
        }
    }
    Ok(Some(exit))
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

fn trust_bundle(vector: &Vector, listed: Option<&Listed>) -> Result<(), String> {
    let options = Options::read(vector, &["now", "historical"])?;
    let now = options.now()?;
    let historical = options.flag("historical")?;
    let expected_exit = expected_exit(vector, listed, true)?.unwrap_or_default();
    let result = trust::update(
        file(vector, "input/current.json")?,
        &pin(vector)?,
        file(vector, "input/candidate.json")?,
        now,
        historical,
    );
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

fn receipt(vector: &Vector, listed: Option<&Listed>) -> Result<(), String> {
    let options = Options::read(
        vector,
        &[
            "now",
            "max_skew",
            "historical",
            "strict_revocation",
            "require_inclusion",
            "require_witnessed",
            "require_status",
            "status_max_age",
            "accept_suspended",
            "i_am_audience",
            "expected_aud",
            "expected_nonce",
        ],
    )?;
    let mut verify_options = VerifyOptions::new(options.now()?);
    if let Some(skew) = options.number("max_skew")? {
        verify_options.max_skew =
            u32::try_from(skew).map_err(|_| "max_skew is too large".to_owned())?;
    }
    verify_options.historical = options.flag("historical")?;
    verify_options.strict_revocation = options.flag("strict_revocation")?;
    verify_options.require_inclusion = options.flag("require_inclusion")?;
    verify_options.require_witnessed = options.flag("require_witnessed")?;
    verify_options.require_status = options.flag("require_status")?;
    verify_options.status_max_age = options.number("status_max_age")?;
    verify_options.accept_suspended = options.flag("accept_suspended")?;
    verify_options.i_am_audience = options.flag("i_am_audience")?;
    verify_options.expected_aud = options.text("expected_aud")?;
    verify_options.expected_nonce = options.text("expected_nonce")?;
    let expected_exit = expected_exit(vector, listed, vector.kind == Kind::Receipt)?;
    let bundle = TrustBundle::from_anchor(file(vector, "input/trust.json")?, &pin(vector)?)
        .map_err(|error| format!("the trust bundle is not accepted: {error}"))?;
    let extras = Extras {
        prev: vector.files.get("input/prev.json").cloned(),
        status_list: vector
            .files
            .get("input/status-list.json")
            .or_else(|| vector.files.get("input/status-list.jwt"))
            .cloned(),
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
    if let Some(listed) = listed {
        let result = report.result.as_str();
        if result != listed.result {
            return Err(format!(
                "the result is {result}, the manifest says {}",
                listed.result
            ));
        }
    }
    if let Some(expected_exit) = expected_exit {
        if report.exit_code().to_string() != expected_exit {
            return Err(format!(
                "the exit code is {}, expected {expected_exit}",
                report.exit_code()
            ));
        }
    }
    Ok(())
}
