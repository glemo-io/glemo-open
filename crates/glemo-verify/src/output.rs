//! Exit codes, failures and the text and JSON forms of what the program prints.

use core::fmt::Write as _;
use glemo_verify_core::Report;
use std::io::{self, Write};

pub(crate) const INVALID: u8 = 1;
pub(crate) const INPUT: u8 = 3;
pub(crate) const TRUST: u8 = 4;
pub(crate) const USAGE: u8 = 64;

/// Why a command did not run to a verdict: the exit code of profile section 6.4 and the message for the user.
#[derive(Debug)]
pub(crate) struct Failure {
    pub(crate) code: u8,
    pub(crate) message: String,
}

impl Failure {
    pub(crate) fn input(message: impl Into<String>) -> Self {
        Self {
            code: INPUT,
            message: message.into(),
        }
    }

    pub(crate) fn trust(message: impl Into<String>) -> Self {
        Self {
            code: TRUST,
            message: message.into(),
        }
    }

    pub(crate) fn usage(message: impl Into<String>) -> Self {
        Self {
            code: USAGE,
            message: message.into(),
        }
    }
}

/// The report as text: one line `status id [code]: detail` per check, then `result: <result>`.
pub(crate) fn text(report: &Report) -> String {
    let mut out = String::new();
    for check in &report.checks {
        let _ = write!(out, "{} {}", check.status.as_str(), check.id);
        if let Some(code) = check.code {
            let _ = write!(out, " {code}");
        }
        let _ = writeln!(out, ": {}", check.detail);
    }
    let _ = writeln!(out, "result: {}", report.result.as_str());
    out
}

pub(crate) fn print(bytes: &[u8]) -> Result<(), Failure> {
    let mut stdout = io::stdout().lock();
    stdout
        .write_all(bytes)
        .and_then(|()| stdout.flush())
        .map_err(|error| Failure::input(format!("cannot write to standard output: {error}")))
}

#[cfg(test)]
mod tests;
