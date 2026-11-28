//! `glemo-vectors generate --out <dir>` writes the conformance vectors into `<dir>`.

#![allow(
    clippy::integer_division_remainder_used,
    clippy::std_instead_of_alloc,
    clippy::std_instead_of_core
)]

use glemo_vectors::WriteOptions;
use std::path::PathBuf;
use std::process::ExitCode;

const HELP: &str = "usage: glemo-vectors generate --out <dir> [--resolve-out-link]

Writes the conformance vectors into <dir>. It replaces TV-C, TV-K, TV-R, fixtures, keys,
README.md and MANIFEST.json there and touches nothing else. The corpus is built in a
private staging directory inside <dir> and moved into place by rename, and a symbolic
link at any of those paths is replaced, never followed.

  --out <dir>          the output directory, created if it does not exist
  --resolve-out-link   follow <dir> when it is itself a symbolic link. Without the flag
                       the command refuses, because a link standing where the output
                       directory should be would send the files somewhere else. Only the
                       last component of <dir> is checked: links among its parents are
                       fine. On macOS /tmp and /var are links to /private/tmp and
                       /private/var, so --out /tmp/vectors needs no flag and --out /tmp
                       does.
  --help               print this text
";

fn main() -> ExitCode {
    let mut out = None;
    let mut generate = false;
    let mut options = WriteOptions::default();
    let mut arguments = std::env::args().skip(1);
    while let Some(argument) = arguments.next() {
        match argument.as_str() {
            "--help" | "-h" => {
                print!("{HELP}");
                return ExitCode::SUCCESS;
            }
            "generate" if !generate => generate = true,
            "--out" if out.is_none() => out = arguments.next().map(PathBuf::from),
            "--resolve-out-link" => options.resolve_output_link = true,
            _ => return usage(),
        }
    }
    let (true, Some(out)) = (generate, out) else {
        return usage();
    };
    match glemo_vectors::corpus().write_with(&out, options) {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("glemo-vectors: {error}");
            ExitCode::FAILURE
        }
    }
}

fn usage() -> ExitCode {
    eprintln!("usage: glemo-vectors generate --out <dir> [--resolve-out-link]; --help says more");
    ExitCode::from(64)
}
