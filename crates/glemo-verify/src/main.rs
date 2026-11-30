//! Command line verifier for Glemo decision receipts.
//!
//! The program is offline: it opens no network connection and has no code that could. Its exit codes are those of
//! profile section 6.4 and no others.

#![forbid(unsafe_code)]

extern crate alloc;

mod cli;
mod corpus;
mod input;
mod output;
mod receipt;
mod status;
mod trust;
mod vectors;

use std::env;
use std::io::{self, Write};
use std::process::ExitCode;

fn main() -> ExitCode {
    match cli::run(env::args_os()) {
        Ok(code) => ExitCode::from(code),
        Err(failure) => {
            let _ = writeln!(io::stderr(), "glemo-verify: {}", failure.message);
            ExitCode::from(failure.code)
        }
    }
}
