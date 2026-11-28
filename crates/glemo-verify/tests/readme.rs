//! The quick start of `README.md`, run as written from the root of the repository.

use std::fs;
use std::path::PathBuf;
use std::process::Command;

const PREFIX: &str = "cargo run -p glemo-verify -- ";

fn root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../..")
}

/// The words of a command, with `"$(cat FILE)"` replaced by the contents of `FILE` as the shell would read them.
fn arguments(command: &str) -> Vec<String> {
    let mut words = Vec::new();
    let mut rest = command.trim();
    while !rest.is_empty() {
        if let Some(after) = rest.strip_prefix("\"$(cat ") {
            let end = after.find(")\"").expect("the end of the substitution");
            let path = &after[..end];
            let text = fs::read_to_string(root().join(path)).unwrap_or_else(|_| panic!("{path}"));
            words.push(text.trim_end_matches('\n').to_owned());
            rest = after[end + 2..].trim_start();
        } else {
            let end = rest.find(char::is_whitespace).unwrap_or(rest.len());
            words.push(rest[..end].to_owned());
            rest = rest[end..].trim_start();
        }
    }
    words
}

#[test]
fn the_quick_start_runs_as_written() {
    let readme = fs::read_to_string(root().join("README.md")).expect("README.md");
    let section = &readme[readme
        .find("\n## Quick start\n")
        .expect("a quick start section")..];
    let block = &section[section.find("```sh\n").expect("a shell block") + "```sh\n".len()..];
    let block = block[..block.find("```").expect("the end of the block")].replace(" \\\n", " ");
    let mut lines = block.lines().filter(|line| !line.trim().is_empty());
    let mut codes = Vec::new();
    while let Some(line) = lines.next() {
        let command = line
            .strip_prefix(PREFIX)
            .unwrap_or_else(|| panic!("not a command of glemo-verify: {line}"));
        let expected: i32 = lines
            .next()
            .and_then(|next| next.strip_prefix("echo $?  # "))
            .unwrap_or_else(|| panic!("no exit code after: {line}"))
            .parse()
            .expect("an exit code");
        let output = Command::new(env!("CARGO_BIN_EXE_glemo-verify"))
            .args(arguments(command))
            .current_dir(root())
            .output()
            .expect("the binary starts");
        assert_eq!(
            output.status.code(),
            Some(expected),
            "{line}\n{}{}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        );
        codes.push(expected);
    }
    assert_eq!(codes, [0, 0, 1]);
}
