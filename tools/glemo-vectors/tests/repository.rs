//! Files of the repository that must agree with each other: the commands CI runs and the ones `CONTRIBUTING.md`
//! documents, and the mutants `.cargo/mutants.toml` leaves out and the reasons `mutants-equivalent.md` gives.

extern crate alloc;

use alloc::collections::BTreeSet;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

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

fn dco_script() -> String {
    let ci = read(".github/workflows/ci.yml");
    let job = &ci[ci.find("\n  dco:\n").expect("the dco job")..];
    let start = job.find("        run: |\n").expect("the script of the dco job");
    job[start + "        run: |\n".len()..]
        .lines()
        .take_while(|line| line.is_empty() || line.starts_with("          "))
        .map(|line| line.get(10..).unwrap_or(""))
        .collect::<Vec<_>>()
        .join("\n")
}

fn git(dir: &Path, args: &[&str], author: Option<(&str, &str)>) -> String {
    let mut command = Command::new("git");
    command
        .current_dir(dir)
        .env("GIT_CONFIG_GLOBAL", "/dev/null")
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .env("GIT_COMMITTER_NAME", "Committer")
        .env("GIT_COMMITTER_EMAIL", "committer@example.test");
    if let Some((name, email)) = author {
        command
            .env("GIT_AUTHOR_NAME", name)
            .env("GIT_AUTHOR_EMAIL", email);
    }
    let output = command.args(args).output().expect("git starts");
    assert!(
        output.status.success(),
        "git {args:?}: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    String::from_utf8(output.stdout)
        .expect("UTF-8")
        .trim()
        .to_owned()
}

fn commit(dir: &Path, author: (&str, &str), message: &str) -> String {
    git(
        dir,
        &["commit", "--allow-empty", "--quiet", "--message", message],
        Some(author),
    );
    git(dir, &["rev-parse", "HEAD"], None)
}

fn dco(dir: &Path, base: &str, head: &str) -> (i32, String) {
    let output = Command::new("bash")
        .args(["--noprofile", "--norc", "-eo", "pipefail", "-c"])
        .arg(dco_script())
        .current_dir(dir)
        .env("EVENT", "pull_request")
        .env("BASE", base)
        .env("HEAD", head)
        .env("GIT_CONFIG_GLOBAL", "/dev/null")
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .output()
        .expect("bash starts");
    (
        output.status.code().expect("the script exited by itself"),
        String::from_utf8_lossy(&output.stdout).into_owned(),
    )
}

#[test]
fn the_dco_check_exempts_the_dependabot_identity_and_no_other_bot_name() {
    let dir = PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join("dco");
    if dir.exists() {
        fs::remove_dir_all(&dir).expect("the old scratch directory is removed");
    }
    fs::create_dir_all(&dir).expect("a scratch directory");
    git(&dir, &["init", "--quiet"], None);
    let human = ("Ada Lovelace", "ada@example.test");
    let sign_off = "Signed-off-by: Ada Lovelace <ada@example.test>";
    let base = commit(&dir, human, &format!("chore: base\n\n{sign_off}"));
    let dependabot = commit(
        &dir,
        (
            "dependabot[bot]",
            "49699333+dependabot[bot]@users.noreply.github.com",
        ),
        "chore(deps): bump a crate",
    );
    assert_eq!(dco(&dir, &base, &dependabot), (0, String::new()));
    let signed = commit(&dir, human, &format!("fix: a change\n\n{sign_off}"));
    assert_eq!(dco(&dir, &dependabot, &signed), (0, String::new()));
    let impostor = commit(
        &dir,
        ("Mallory [bot]", "mallory@example.test"),
        "feat: no sign-off",
    );
    let (status, out) = dco(&dir, &signed, &impostor);
    assert_eq!(status, 1, "{out}");
    assert!(out.contains(&impostor), "{out}");
    let renamed = commit(
        &dir,
        ("dependabot[bot]", "mallory@example.test"),
        "feat: no sign-off",
    );
    let (status, out) = dco(&dir, &impostor, &renamed);
    assert_eq!(status, 1, "{out}");
}

#[test]
fn the_weekly_mutation_run_allows_each_mutant_the_timeout_of_the_last_full_run() {
    let workflow = read(".github/workflows/mutants.yml");
    let runs: Vec<Vec<&str>> = workflow
        .lines()
        .filter_map(|line| line.trim().strip_prefix("run: cargo mutants "))
        .map(|command| command.split_whitespace().collect())
        .collect();
    assert_eq!(runs.len(), 1, "{runs:?}");
    assert!(
        runs.iter()
            .all(|words| words.windows(2).any(|pair| pair == ["--timeout", "900"])),
        "{runs:?}"
    );
}

#[test]
fn every_excluded_glob_is_named_in_mutants_equivalent() {
    let config = read(".cargo/mutants.toml");
    let line = config
        .lines()
        .find_map(|line| line.strip_prefix("exclude_globs = ["))
        .expect("exclude_globs");
    let globs: Vec<&str> = line
        .trim_end_matches(']')
        .split(',')
        .map(|glob| glob.trim().trim_matches('"'))
        .filter(|glob| !glob.is_empty())
        .collect();
    assert_eq!(globs, ["**/kani.rs"]);
    let text = read("mutants-equivalent.md");
    for glob in globs {
        assert!(text.contains(&format!("`{glob}`")), "{glob}");
    }
}

fn planning_words(path: &Path, offenders: &mut Vec<String>) {
    if path.is_dir() {
        for entry in fs::read_dir(path).expect("a readable directory") {
            planning_words(&entry.expect("an entry").path(), offenders);
        }
        return;
    }
    let Ok(text) = String::from_utf8(fs::read(path).expect("a readable file")) else {
        return;
    };
    for (number, line) in text.lines().enumerate() {
        let lower = line.to_lowercase();
        if lower
            .split(|c: char| !c.is_ascii_alphanumeric())
            .any(|word| word == "slice" || word == "slices")
        {
            offenders.push(format!("{}:{}", path.display(), number + 1));
        }
    }
}

#[test]
fn the_public_corpus_and_documents_do_not_speak_of_the_internal_plan() {
    let root = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../..");
    let mut offenders = Vec::new();
    planning_words(&root.join("vectors"), &mut offenders);
    for entry in fs::read_dir(&root).expect("the root of the repository") {
        let path = entry.expect("an entry").path();
        if path.extension().is_some_and(|extension| extension == "md") {
            planning_words(&path, &mut offenders);
        }
    }
    assert!(offenders.is_empty(), "{offenders:#?}");
}
