//! Exit codes, failures and the text and JSON forms of what the program prints.

use crate::cli::Format;
use core::fmt::Write as _;
use glemo_verify_core::{Report, StatusInfo};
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

/// The report of a receipt as text: one line `status id [code]: detail` per check, then, when a state was read,
/// `state: <state>, as of <date>`, then `result: <result>`.
pub(crate) fn text(report: &Report) -> String {
    render(report, receipt_state)
}

/// The report of a status list as text: the lines of a receipt report, but with `list: <uri>` and a `state:` line that
/// names the entry that was read, or says that none was, whenever the token is authentic.
pub(crate) fn status_text(report: &Report) -> String {
    render(report, list_state)
}

fn receipt_state(status: &StatusInfo) -> String {
    status.as_of.map_or_else(String::new, |as_of| {
        format!(
            "state: {}, as of {} ({as_of})\n",
            status.state.as_str(),
            utc(as_of)
        )
    })
}

fn list_state(status: &StatusInfo) -> String {
    let state = match (status.idx, status.as_of) {
        (Some(idx), Some(as_of)) => format!(
            "entry {idx} is {}, as of {} ({as_of})",
            status.state.as_str(),
            utc(as_of)
        ),
        (Some(idx), None) => format!("entry {idx} was not read"),
        (None, _) => {
            "no entry was read, because no --idx was given: only the token was checked".to_owned()
        }
    };
    format!("list: {}\nstate: {state}\n", status.uri)
}

fn render(report: &Report, state: fn(&StatusInfo) -> String) -> String {
    let mut out = String::new();
    for check in &report.checks {
        let _ = write!(out, "{} {}", check.status.as_str(), check.id);
        if let Some(code) = check.code {
            let _ = write!(out, " {code}");
        }
        let _ = writeln!(out, ": {}", check.detail);
    }
    if let Some(status) = &report.status {
        out.push_str(&state(status));
    }
    let _ = writeln!(out, "result: {}", report.result.as_str());
    out
}

/// A Unix time as `YYYY-MM-DDThh:mm:ssZ` in the proleptic Gregorian calendar, by the days-to-civil algorithm of Howard
/// Hinnant with the year counted from 1 March.
fn utc(unix: u64) -> String {
    let days = unix.div_euclid(86_400) + 719_468;
    let seconds = unix.rem_euclid(86_400);
    let era = days.div_euclid(146_097);
    let day_of_era = days.rem_euclid(146_097);
    let year_of_era = (day_of_era - day_of_era.div_euclid(1_460) + day_of_era.div_euclid(36_524)
        - day_of_era.div_euclid(146_096))
    .div_euclid(365);
    let day_of_year =
        day_of_era - (365 * year_of_era + year_of_era.div_euclid(4) - year_of_era.div_euclid(100));
    let month_from_march = (5 * day_of_year + 2).div_euclid(153);
    let day = day_of_year - (153 * month_from_march + 2).div_euclid(5) + 1;
    let (month, carry) = if month_from_march < 10 {
        (month_from_march + 3, 0)
    } else {
        (month_from_march - 9, 1)
    };
    let year = year_of_era + era * 400 + carry;
    format!(
        "{year:04}-{month:02}-{day:02}T{:02}:{:02}:{:02}Z",
        seconds.div_euclid(3_600),
        seconds.rem_euclid(3_600).div_euclid(60),
        seconds.rem_euclid(60)
    )
}

/// Prints the report in `format` (as `text` writes it, for the text format) unless `quiet`, and returns the exit code of
/// the report; with `warnings_as_errors` a valid result that carries a warning is 1.
pub(crate) fn finish(
    report: &Report,
    format: Format,
    quiet: bool,
    warnings_as_errors: bool,
    text: fn(&Report) -> String,
) -> Result<u8, Failure> {
    if !quiet {
        match format {
            Format::Json => print(report.to_json().as_bytes())?,
            Format::Text => print(text(report).as_bytes())?,
        }
    }
    let code = report.exit_code();
    Ok(
        if code == 0 && warnings_as_errors && !report.warnings().is_empty() {
            INVALID
        } else {
            code
        },
    )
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
