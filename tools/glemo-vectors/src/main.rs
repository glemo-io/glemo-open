//! `glemo-vectors generate --out <dir>` writes the conformance vectors into `<dir>`.

#![allow(
    clippy::integer_division_remainder_used,
    clippy::std_instead_of_alloc,
    clippy::std_instead_of_core
)]

use std::path::PathBuf;
use std::process::ExitCode;

fn main() -> ExitCode {
    let mut arguments = std::env::args().skip(1);
    let (Some(command), Some(flag), Some(out), None) = (
        arguments.next(),
        arguments.next(),
        arguments.next(),
        arguments.next(),
    ) else {
        return usage();
    };
    if command != "generate" || flag != "--out" {
        return usage();
    }
    match glemo_vectors::corpus().write(&PathBuf::from(out)) {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("glemo-vectors: {error}");
            ExitCode::FAILURE
        }
    }
}

fn usage() -> ExitCode {
    eprintln!("usage: glemo-vectors generate --out <dir>");
    ExitCode::from(64)
}
