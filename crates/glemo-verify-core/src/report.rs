//! The report of a verification (profile section 6.3) and its JSON form with a fixed key order.

use alloc::string::String;
use alloc::vec::Vec;
use core::fmt::Write;
use glemo_formats::Code;
use glemo_formats::jcs;
use glemo_formats::json::Value;

/// The identifier of the check that applies the clock of the trust bundle; a failure of it is a trust error.
pub(crate) const TRUST_BUNDLE: &str = "trust_bundle";

/// The result of a verification.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum Result3 {
    /// No check failed and nothing the mode requires is missing.
    Valid,
    /// A fatal check failed.
    Invalid,
    /// No fatal check failed, but an input the mode requires is missing or an input this version does not verify was
    /// given.
    Indeterminate,
}

impl Result3 {
    /// The name in the JSON report.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Valid => "valid",
            Self::Invalid => "invalid",
            Self::Indeterminate => "indeterminate",
        }
    }
}

/// What became of a check.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum CheckStatus {
    /// The check ran and passed.
    Pass,
    /// The check ran and failed; its code is fatal.
    Fail,
    /// The check ran and raised a warning.
    Warn,
    /// The check was not run because the input it needs was not given. A check that stands for a warning that
    /// the absence of that input produces carries that warning's code.
    Skipped,
    /// An input for the check was given and this version of the verifier does not verify it, so nothing is concluded
    /// from it and the result is never `valid`.
    Unsupported,
}

impl CheckStatus {
    /// The name in the JSON report.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Pass => "pass",
            Self::Fail => "fail",
            Self::Warn => "warn",
            Self::Skipped => "skipped",
            Self::Unsupported => "unsupported",
        }
    }
}

/// One check of the algorithm of profile section 3.2.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct Check {
    /// The check: `envelope`, `headers`, `payload`, `sig_policy`, `trust_bundle`, `decision_signer`, `keys`,
    /// `signature.N` for the signature at index N, `time`, `disclosures`, `key_binding`, `status_token`,
    /// `status_freshness`, `status`, `inclusion`,
    /// `attestations`, `policy_document`, `nullifiers`, `prev`, `mandate_chain` or `agent_identity`.
    pub id: String,
    /// What became of it.
    pub status: CheckStatus,
    /// The registry code of a failure or a warning.
    pub code: Option<Code>,
    /// A fixed description, with the JSON pointer of the offending member when there is one.
    pub detail: String,
}

/// Who asserts what in the receipt (profile section 3.2 step 4b).
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct AssertedBy {
    /// The `kid` of the decider, or the issuer when the issuer decided.
    pub decision: String,
    /// The issuer.
    pub evidence: String,
    /// The issuer.
    pub policy: String,
}

/// The state of a receipt in its status list (profile sections 3.7 and 5.5.2).
///
/// A state read from a list is the state as of the `iat` of that list, never the state now.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum StatusState {
    /// No state was read: no status list was given, or the list does not say the state of the receipt now or at all.
    Unknown,
    /// The entry reads `0x00`: the receipt was valid.
    Valid,
    /// The entry reads `0x01`: the receipt was revoked, finally.
    Invalid,
    /// The entry reads `0x02`: the receipt was suspended, which can be undone.
    Suspended,
    /// The entry reads `0x03`: the receipt was consumed, which a receipt must never be.
    Consumed,
}

impl StatusState {
    /// The name in the JSON report.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Unknown => "unknown",
            Self::Valid => "valid",
            Self::Invalid => "invalid",
            Self::Suspended => "suspended",
            Self::Consumed => "consumed",
        }
    }

    /// The state an entry of two bits holds: `0x00` to `0x03`.
    pub(crate) const fn from_entry(entry: u8) -> Self {
        match entry & 3 {
            0 => Self::Valid,
            1 => Self::Invalid,
            2 => Self::Suspended,
            _ => Self::Consumed,
        }
    }
}

/// What the report says about the status of the receipt.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct StatusInfo {
    /// The state.
    pub state: StatusState,
    /// The `iat` of the status list the state comes from: the date the state is as of. `None` while the state is
    /// unknown.
    pub as_of: Option<u64>,
    /// The URI of the status list.
    pub uri: String,
    /// The index of the entry that was asked for: the one of the receipt, or the one given to
    /// [`verify_status_list_token`](crate::verify_status_list_token), and `None` when that call gave none.
    pub idx: Option<u64>,
}

/// What the report says about the log.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct TransparencyInfo {
    /// The log of the checkpoint.
    pub log_id: Option<String>,
    /// The size of the tree of the checkpoint.
    pub tree_size: Option<u64>,
    /// The position of the receipt in the log.
    pub leaf_index: Option<u64>,
    /// The time of the checkpoint.
    pub checkpoint_timestamp: Option<u64>,
    /// Whether the checkpoint has the co-signatures its policy requires.
    pub witnessed: bool,
    /// How many witnesses co-signed it.
    pub witness_count: u32,
    /// Whether the log is anchored on chain; the offline core never says.
    pub anchored: Option<bool>,
    /// The time of the checkpoint that the conclusion holds as of; `None` while there is none.
    pub as_of: Option<u64>,
}

/// The outcome of a verification.
///
/// [`to_json`](Self::to_json) is its stable serialization: the same report is the same bytes everywhere.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct Report {
    /// The result.
    pub result: Result3,
    /// Every check that ran, in the order of the algorithm.
    pub checks: Vec<Check>,
    /// Who asserts the decision, present when the receipt was not rejected.
    pub asserted_by: Option<AssertedBy>,
    /// The payload of the receipt, as signed, when it parsed.
    pub claims: Option<Value>,
    /// The status of the receipt, once step 10 was reached.
    pub status: Option<StatusInfo>,
    /// The log, once step 11 was reached.
    pub transparency: Option<TransparencyInfo>,
    /// The profile this verifier implements.
    pub profile: String,
}

impl Report {
    /// The code of the first failed check, which is the reason a receipt is `invalid`.
    #[must_use]
    pub fn code(&self) -> Option<Code> {
        self.checks
            .iter()
            .find(|check| check.status == CheckStatus::Fail)
            .and_then(|check| check.code)
    }

    /// The warnings the report carries, each once, in the order they were raised. A warning that stands for a missing
    /// input, such as `W_STATUS_UNKNOWN`, is included.
    #[must_use]
    pub fn warnings(&self) -> Vec<Code> {
        let mut seen = Vec::new();
        for code in self.checks.iter().filter_map(|check| check.code) {
            if code.is_warning() && !seen.contains(&code) {
                seen.push(code);
            }
        }
        seen
    }

    /// The exit code of profile section 6.4: 0 for `valid`, 1 for `invalid`, 2 for `indeterminate` and 4 when the
    /// first failure is the trust bundle.
    #[must_use]
    pub fn exit_code(&self) -> u8 {
        match self.result {
            Result3::Valid => 0,
            Result3::Indeterminate => 2,
            Result3::Invalid => {
                let trust = self
                    .checks
                    .iter()
                    .find(|check| check.status == CheckStatus::Fail)
                    .is_some_and(|check| check.id == TRUST_BUNDLE);
                if trust { 4 } else { 1 }
            }
        }
    }

    /// The report as JSON with a fixed key order and no whitespace: `result`, `checks`, `asserted_by`, `claims`,
    /// `status`, `transparency` and `profile`. The claims are written in the canonical form of RFC 8785.
    #[must_use]
    pub fn to_json(&self) -> String {
        let mut out = String::new();
        out.push_str("{\"result\":");
        string(&mut out, self.result.as_str());
        out.push_str(",\"checks\":[");
        for (position, check) in self.checks.iter().enumerate() {
            if position > 0 {
                out.push(',');
            }
            out.push_str("{\"id\":");
            string(&mut out, &check.id);
            out.push_str(",\"status\":");
            string(&mut out, check.status.as_str());
            out.push_str(",\"code\":");
            optional(&mut out, check.code.map(Code::as_str));
            out.push_str(",\"detail\":");
            string(&mut out, &check.detail);
            out.push('}');
        }
        out.push_str("],\"asserted_by\":");
        match &self.asserted_by {
            Some(asserted) => {
                out.push_str("{\"decision\":");
                string(&mut out, &asserted.decision);
                out.push_str(",\"evidence\":");
                string(&mut out, &asserted.evidence);
                out.push_str(",\"policy\":");
                string(&mut out, &asserted.policy);
                out.push('}');
            }
            None => out.push_str("null"),
        }
        out.push_str(",\"claims\":");
        match &self.claims {
            Some(claims) => out.push_str(&String::from_utf8_lossy(&jcs::to_vec(claims))),
            None => out.push_str("null"),
        }
        out.push_str(",\"status\":");
        match &self.status {
            Some(status) => {
                out.push_str("{\"state\":");
                string(&mut out, status.state.as_str());
                out.push_str(",\"as_of\":");
                number(&mut out, status.as_of);
                out.push_str(",\"uri\":");
                string(&mut out, &status.uri);
                out.push_str(",\"idx\":");
                number(&mut out, status.idx);
                out.push('}');
            }
            None => out.push_str("null"),
        }
        out.push_str(",\"transparency\":");
        match &self.transparency {
            Some(transparency) => {
                out.push_str("{\"log_id\":");
                optional(&mut out, transparency.log_id.as_deref());
                out.push_str(",\"tree_size\":");
                number(&mut out, transparency.tree_size);
                out.push_str(",\"leaf_index\":");
                number(&mut out, transparency.leaf_index);
                out.push_str(",\"checkpoint_timestamp\":");
                number(&mut out, transparency.checkpoint_timestamp);
                let _ = write!(
                    out,
                    ",\"witnessed\":{},\"witness_count\":{},\"anchored\":",
                    transparency.witnessed, transparency.witness_count
                );
                match transparency.anchored {
                    Some(anchored) => {
                        let _ = write!(out, "{anchored}");
                    }
                    None => out.push_str("null"),
                }
                out.push_str(",\"as_of\":");
                number(&mut out, transparency.as_of);
                out.push('}');
            }
            None => out.push_str("null"),
        }
        out.push_str(",\"profile\":");
        string(&mut out, &self.profile);
        out.push('}');
        out
    }
}

fn number(out: &mut String, value: Option<u64>) {
    match value {
        Some(value) => {
            let _ = write!(out, "{value}");
        }
        None => out.push_str("null"),
    }
}

fn optional(out: &mut String, value: Option<&str>) {
    match value {
        Some(value) => string(out, value),
        None => out.push_str("null"),
    }
}

fn string(out: &mut String, text: &str) {
    out.push('"');
    for character in text.chars() {
        match character {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            '\u{08}' => out.push_str("\\b"),
            '\u{0c}' => out.push_str("\\f"),
            control if control < '\u{20}' => {
                let _ = write!(out, "\\u{:04x}", u32::from(control));
            }
            other => out.push(other),
        }
    }
    out.push('"');
}

#[cfg(test)]
mod survivors;
