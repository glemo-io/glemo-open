//! `glemo-vectors generate --out <dir>` writes the conformance vectors into a new directory and
//! `glemo-vectors check --against <dir>` compares a directory with them.

#![allow(
    clippy::integer_division_remainder_used,
    clippy::std_instead_of_alloc,
    clippy::std_instead_of_core
)]

use std::ffi::OsString;
use std::path::Path;
use std::process::ExitCode;

const HELP: &str = "usage: glemo-vectors generate --out <dir>
       glemo-vectors check --against <dir>

generate  writes the conformance vectors into <dir>, a path where nothing exists yet. It
          creates <dir> and its missing parents, then creates every file and directory new
          inside it. If <dir> already exists, as a directory, a file or a symbolic link, live
          or dangling, it fails and writes nothing. It never replaces files in place.
check     builds the vectors in memory and compares them byte for byte with what the emitter
          owns in <dir>: README.md, MANIFEST.json, TV-C, TV-K, TV-R, TV-P, TV-S, fixtures and keys. It
          reports the first difference, ignores everything else, such as LICENSE, and writes
          nothing.

To regenerate the committed corpus in vectors after changing the emitter, run from the root
of the repository, where target/vectors-new does not exist:

  cargo run -p glemo-vectors -- generate --out target/vectors-new
  diff -r vectors target/vectors-new
  rm -r vectors/README.md vectors/MANIFEST.json vectors/TV-C vectors/TV-K vectors/TV-R \\
        vectors/TV-P vectors/TV-S vectors/fixtures vectors/keys
  mv target/vectors-new/* vectors/
  rmdir target/vectors-new
  cargo run -p glemo-vectors -- check --against vectors

Review the diff before replacing anything: the only difference it should show besides your
change is that LICENSE is only in vectors. The rm and mv steps keep vectors/LICENSE.

Exit status: 0 on success, 1 when check finds a difference, 2 when generate refuses or fails
or check cannot read <dir>, 64 on a usage error.

  --help    print this text
";

fn main() -> ExitCode {
    let arguments: Vec<OsString> = std::env::args_os().skip(1).collect();
    if arguments
        .iter()
        .any(|argument| argument == "--help" || argument == "-h")
    {
        print!("{HELP}");
        return ExitCode::SUCCESS;
    }
    let [command, flag, dir] = arguments.as_slice() else {
        return usage();
    };
    let dir = Path::new(dir);
    match (command.to_str(), flag.to_str()) {
        (Some("generate"), Some("--out")) => generate(dir),
        (Some("check"), Some("--against")) => check(dir),
        _ => usage(),
    }
}

fn generate(out: &Path) -> ExitCode {
    match glemo_vectors::corpus().write(out) {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("glemo-vectors: {error}");
            ExitCode::from(2)
        }
    }
}

fn check(dir: &Path) -> ExitCode {
    match glemo_vectors::corpus().compare(dir) {
        Ok(None) => {
            println!("{} matches the generated corpus", dir.display());
            ExitCode::SUCCESS
        }
        Ok(Some(difference)) => {
            eprintln!(
                "glemo-vectors: {} does not match the generated corpus: {difference}",
                dir.display()
            );
            ExitCode::FAILURE
        }
        Err(error) => {
            eprintln!("glemo-vectors: {error}");
            ExitCode::from(2)
        }
    }
}

fn usage() -> ExitCode {
    eprintln!(
        "usage: glemo-vectors generate --out <dir> | glemo-vectors check --against <dir>; --help says more"
    );
    ExitCode::from(64)
}
