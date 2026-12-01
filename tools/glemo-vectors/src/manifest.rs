//! `MANIFEST.json`: for every vector, the result, the fatal code, the warnings and the exit code that the profile
//! requires. Every expectation is written out by hand from the profile text where the vector is defined; none of them is
//! read from the output of a verifier.

use serde_json::{Value, json};

const DESCRIPTION: &str = "Expectations of the Glemo conformance vectors, written from the profile text and not copied from the output of a verifier. result is valid, invalid or indeterminate for a report, and trust_error for a trust bundle that is not accepted. code is the first fatal check in the order of section 3.2, and null when none fails. warnings are the warning codes the vector is meant to raise. A verifier that is given only the inputs of a vector also reports W_STATUS_UNKNOWN and W_INCLUSION_UNKNOWN when it reaches steps 10 and 11 (section 3.8), and those two are left out of warnings; a verifier agrees with a vector when its result, its first fatal code, its exit code and its other warnings, as a set, are the ones listed. A deferred vector has no directory: this version of the verifier does not yet cover it, and deferred.feature names the feature that will.";

/// What a verifier must do with the inputs of a vector.
#[derive(Clone)]
pub(crate) struct Expectation {
    pub(crate) result: &'static str,
    pub(crate) code: Option<&'static str>,
    pub(crate) warnings: Vec<&'static str>,
    pub(crate) exit_code: Option<u8>,
    pub(crate) asserted_by_decision: Option<String>,
}

impl Expectation {
    /// A receipt or an input that is accepted.
    pub(crate) fn valid() -> Self {
        Self {
            result: "valid",
            code: None,
            warnings: Vec::new(),
            exit_code: Some(0),
            asserted_by_decision: None,
        }
    }

    /// A receipt or an input that is rejected with `code`.
    pub(crate) fn invalid(code: &'static str) -> Self {
        Self {
            result: "invalid",
            code: Some(code),
            warnings: Vec::new(),
            exit_code: Some(1),
            asserted_by_decision: None,
        }
    }

    /// A receipt that no check rejects and that the inputs cannot establish, as a required status list that gives no state.
    pub(crate) fn indeterminate() -> Self {
        Self {
            result: "indeterminate",
            code: None,
            warnings: Vec::new(),
            exit_code: Some(2),
            asserted_by_decision: None,
        }
    }

    /// A trust bundle that is not accepted, with `code`.
    pub(crate) fn trust_error(code: &'static str) -> Self {
        Self {
            result: "trust_error",
            code: Some(code),
            warnings: Vec::new(),
            exit_code: Some(4),
            asserted_by_decision: None,
        }
    }

    pub(crate) fn warns(mut self, warnings: &[&'static str]) -> Self {
        self.warnings = warnings.to_vec();
        self
    }

    pub(crate) fn asserted_by(mut self, decision: impl Into<String>) -> Self {
        self.asserted_by_decision = Some(decision.into());
        self
    }

    pub(crate) fn without_exit_code(mut self) -> Self {
        self.exit_code = None;
        self
    }
}

/// A vector that is listed but not yet covered by this version, and the feature that will cover it.
pub(crate) struct Deferred {
    pub(crate) feature: &'static str,
    pub(crate) reason: &'static str,
}

/// One entry of the manifest.
pub(crate) struct Entry {
    pub(crate) id: String,
    pub(crate) suite: &'static str,
    pub(crate) title: String,
    pub(crate) section: String,
    pub(crate) command: Option<&'static str>,
    pub(crate) expectation: Option<Expectation>,
    pub(crate) deferred: Option<Deferred>,
}

impl Entry {
    fn to_json(&self) -> Value {
        let mut entry = json!({
            "id": self.id,
            "suite": self.suite,
            "title": self.title,
            "section": self.section,
        });
        if let Some(deferred) = &self.deferred {
            entry["deferred"] = json!({"feature": deferred.feature, "reason": deferred.reason});
        } else {
            entry["path"] = format!("{}/{}", self.suite, self.id).into();
        }
        entry["command"] = self.command.map_or(Value::Null, Value::from);
        if let Some(expectation) = &self.expectation {
            entry["result"] = expectation.result.into();
            entry["code"] = expectation.code.map_or(Value::Null, Value::from);
            entry["warnings"] = expectation.warnings.clone().into();
            entry["exit_code"] = expectation.exit_code.map_or(Value::Null, Value::from);
            if let Some(decision) = &expectation.asserted_by_decision {
                entry["asserted_by"] = json!({"decision": decision});
            }
        }
        entry
    }
}

/// The bytes of `MANIFEST.json`, entries in suite and id order.
pub(crate) fn render(mut entries: Vec<Entry>) -> Vec<u8> {
    entries.sort_by(|a, b| (a.suite, &a.id).cmp(&(b.suite, &b.id)));
    let document = json!({
        "format": 1,
        "licence": "CC0-1.0",
        "profile": "glemo-receipt/1.0",
        "description": DESCRIPTION,
        "vectors": entries.iter().map(Entry::to_json).collect::<Vec<_>>(),
    });
    let mut bytes = serde_json::to_vec_pretty(&document).expect("serializable");
    bytes.push(b'\n');
    bytes
}
