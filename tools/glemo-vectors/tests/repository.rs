//! Files of the repository that must agree with each other: the commands CI runs and the ones `CONTRIBUTING.md`
//! documents, and the mutants `.cargo/mutants.toml` leaves out and the reasons `mutants-equivalent.md` gives.

extern crate alloc;

use alloc::collections::BTreeSet;
use std::fs;
use std::path::PathBuf;

fn read(path: &str) -> String {
    let root = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../..");
    fs::read_to_string(root.join(path)).unwrap_or_else(|_| panic!("{path}"))
}

fn kani_commands(text: &str, prefix: &str) -> Vec<String> {
    text.lines()
        .filter_map(|line| line.trim().strip_prefix(prefix))
        .filter(|command| command.contains("cargo kani -p "))
        .map(str::to_owned)
        .collect()
}

#[test]
fn ci_runs_the_kani_commands_that_contributing_documents() {
    let ci = kani_commands(&read(".github/workflows/ci.yml"), "run: ");
    let documented = kani_commands(&read("CONTRIBUTING.md"), "");
    assert_eq!(ci.len(), 2, "{ci:?}");
    assert_eq!(ci, documented);
}

fn regex_escape(text: &str) -> String {
    let mut out = String::new();
    for c in text.chars() {
        if "\\.+*?()|[]{}^$".contains(c) {
            out.push('\\');
        }
        out.push(c);
    }
    out
}

fn toml_unescape(text: &str) -> String {
    let mut out = String::new();
    let mut chars = text.chars();
    while let Some(c) = chars.next() {
        if c == '\\' {
            match chars.next() {
                Some(escaped @ ('\\' | '"')) => out.push(escaped),
                other => panic!("unexpected escape {other:?} in {text}"),
            }
        } else {
            out.push(c);
        }
    }
    out
}

fn excluded_patterns() -> BTreeSet<String> {
    let config = read(".cargo/mutants.toml");
    let start = config.find("exclude_re = [").expect("exclude_re") + "exclude_re = [".len();
    let end = start + config[start..].find("\n]").expect("the end of exclude_re");
    config[start..end]
        .lines()
        .map(str::trim)
        .filter(|line| !line.is_empty() && !line.starts_with('#'))
        .map(|line| {
            let quoted = line.strip_suffix(',').unwrap_or(line);
            let inner = quoted
                .strip_prefix('"')
                .and_then(|rest| rest.strip_suffix('"'))
                .unwrap_or_else(|| panic!("not a basic string: {line}"));
            toml_unescape(inner)
        })
        .collect()
}

fn listed_mutants() -> BTreeSet<String> {
    read("mutants-equivalent.md")
        .lines()
        .filter_map(|line| line.strip_prefix("- `"))
        .filter_map(|rest| rest.strip_suffix('`'))
        .map(str::to_owned)
        .collect()
}

#[test]
fn every_excluded_mutant_is_listed_with_its_reason_and_matched_exactly() {
    let listed = listed_mutants();
    assert_eq!(listed.len(), 19, "{listed:#?}");
    let expected: BTreeSet<String> = listed
        .iter()
        .map(|name| format!("^{}$", regex_escape(name)))
        .collect();
    assert_eq!(excluded_patterns(), expected);
}

fn dated_nightlies(text: &str) -> Vec<String> {
    let mut found = Vec::new();
    let mut rest = text;
    while let Some(at) = rest.find("nightly") {
        let tail = &rest[at..];
        let end = tail
            .find(|c: char| !(c.is_ascii_alphanumeric() || c == '-'))
            .unwrap_or(tail.len());
        found.push(tail[..end].to_owned());
        rest = &tail[end..];
    }
    found
}

#[test]
fn every_fuzz_command_names_the_same_dated_nightly() {
    let mut toolchains = BTreeSet::new();
    for (path, count) in [
        (".github/workflows/ci.yml", 1),
        (".github/workflows/fuzz.yml", 1),
        ("CONTRIBUTING.md", 2),
        ("README.md", 1),
    ] {
        let found = dated_nightlies(&read(path));
        assert_eq!(found.len(), count, "{path}: {found:?}");
        toolchains.extend(found);
    }
    assert_eq!(toolchains.len(), 1, "{toolchains:?}");
    let toolchain = toolchains.pop_first().expect("one toolchain");
    let date = toolchain
        .strip_prefix("nightly-")
        .unwrap_or_else(|| panic!("{toolchain} names no date"));
    let shape: String = date
        .chars()
        .map(|c| if c.is_ascii_digit() { 'd' } else { c })
        .collect();
    assert_eq!(shape, "dddd-dd-dd", "{toolchain}");
}
