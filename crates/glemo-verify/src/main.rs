//! Command line verifier for Glemo decision receipts.

use std::env;
use std::process::ExitCode;

const EX_USAGE: u8 = 64;

fn main() -> ExitCode {
    let mut args = env::args().skip(1);
    match args.next().as_deref() {
        Some("--version") => {
            println!("glemo-verify {}", glemo_verify_core::VERSION);
            ExitCode::SUCCESS
        }
        Some("--help") => {
            println!("Usage: glemo-verify [--version | --help]");
            ExitCode::SUCCESS
        }
        _ => {
            eprintln!("glemo-verify: receipt verification is not implemented yet");
            ExitCode::from(EX_USAGE)
        }
    }
}
