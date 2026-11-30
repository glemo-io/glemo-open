//! Files of the repository that must agree with each other: the commands CI runs and the ones `CONTRIBUTING.md`
//! documents, the fuzz toolchain they name, the mutants `.cargo/mutants.toml` leaves out and the reasons
//! `mutants-equivalent.md` gives, the sign-off check of CI, and the words of the public corpus.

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
    assert_eq!(listed.len(), 22, "{listed:#?}");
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
        ("README.md", 2),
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

const DEPENDABOT: &str = "dependabot[bot]";

fn dco_script() -> String {
    let ci = read(".github/workflows/ci.yml");
    let job = &ci[ci.find("\n  dco:\n").expect("the dco job")..];
    let start = job
        .find("        run: |\n")
        .expect("the script of the dco job");
    job[start + "        run: |\n".len()..]
        .lines()
        .take_while(|line| line.is_empty() || line.starts_with("          "))
        .map(|line| line.get(10..).unwrap_or(""))
        .collect::<Vec<_>>()
        .join("\n")
}

const COMMITTER: (&str, &str) = ("Committer", "committer@example.test");
const GITHUB: (&str, &str) = ("GitHub", "noreply@github.com");
const DEPENDABOT_AUTHOR: (&str, &str) = (
    "dependabot[bot]",
    "49699333+dependabot[bot]@users.noreply.github.com",
);

fn git(dir: &Path, args: &[&str], author: Option<(&str, &str)>) -> String {
    git_as(dir, args, author, COMMITTER)
}

fn git_as(
    dir: &Path,
    args: &[&str],
    author: Option<(&str, &str)>,
    committer: (&str, &str),
) -> String {
    let mut command = Command::new("git");
    command
        .current_dir(dir)
        .env("GIT_CONFIG_GLOBAL", "/dev/null")
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .env("GIT_COMMITTER_NAME", committer.0)
        .env("GIT_COMMITTER_EMAIL", committer.1);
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
    commit_by(dir, author, COMMITTER, message)
}

fn commit_by(dir: &Path, author: (&str, &str), committer: (&str, &str), message: &str) -> String {
    git_as(
        dir,
        &["commit", "--allow-empty", "--quiet", "--message", message],
        Some(author),
        committer,
    );
    git(dir, &["rev-parse", "HEAD"], None)
}

fn dco(dir: &Path, base: &str, head: &str, pull_request_author: &str) -> (i32, String) {
    let output = Command::new("bash")
        .args(["--noprofile", "--norc", "-eo", "pipefail", "-c"])
        .arg(dco_script())
        .current_dir(dir)
        .env("EVENT", "pull_request")
        .env("BASE", base)
        .env("HEAD", head)
        .env("PR_AUTHOR", pull_request_author)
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
    let dependabot = commit_by(&dir, DEPENDABOT_AUTHOR, GITHUB, "chore(deps): bump a crate");
    assert_eq!(
        dco(&dir, &base, &dependabot, DEPENDABOT),
        (0, String::new())
    );
    let signed = commit(&dir, human, &format!("fix: a change\n\n{sign_off}"));
    assert_eq!(dco(&dir, &dependabot, &signed, "ada"), (0, String::new()));
    let impostor = commit(
        &dir,
        ("Mallory [bot]", "mallory@example.test"),
        "feat: no sign-off",
    );
    let (status, out) = dco(&dir, &signed, &impostor, DEPENDABOT);
    assert_eq!(status, 1, "{out}");
    assert!(out.contains(&impostor), "{out}");
    let renamed = commit(
        &dir,
        ("dependabot[bot]", "mallory@example.test"),
        "feat: no sign-off",
    );
    let (status, out) = dco(&dir, &impostor, &renamed, DEPENDABOT);
    assert_eq!(status, 1, "{out}");
}

#[test]
fn dco_exempts_dependabot_only_when_it_opened_the_pull_request() {
    let dir = PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join("dco-pull-request-author");
    if dir.exists() {
        fs::remove_dir_all(&dir).expect("the old scratch directory is removed");
    }
    fs::create_dir_all(&dir).expect("a scratch directory");
    git(&dir, &["init", "--quiet"], None);
    let human = ("Ada Lovelace", "ada@example.test");
    let sign_off = "Signed-off-by: Ada Lovelace <ada@example.test>";
    let base = commit(&dir, human, &format!("chore: base\n\n{sign_off}"));
    let dependabot = commit_by(&dir, DEPENDABOT_AUTHOR, GITHUB, "chore(deps): bump a crate");

    assert_eq!(
        dco(&dir, &base, &dependabot, DEPENDABOT),
        (0, String::new())
    );
    for opener in ["ada", "mallory", "dependabot", "dependabot[bot]-2", ""] {
        let (status, out) = dco(&dir, &base, &dependabot, opener);
        assert_eq!(status, 1, "opened by {opener:?}: {out}");
        assert!(out.contains(&dependabot), "opened by {opener:?}: {out}");
    }

    let unsigned = commit(&dir, human, "feat: no sign-off");
    let (status, out) = dco(&dir, &dependabot, &unsigned, DEPENDABOT);
    assert_eq!(status, 1, "{out}");
    assert!(out.contains(&unsigned), "{out}");

    let signed = commit(&dir, human, &format!("fix: a change\n\n{sign_off}"));
    assert_eq!(
        dco(&dir, &unsigned, &signed, DEPENDABOT),
        (0, String::new())
    );
    assert_eq!(dco(&dir, &unsigned, &signed, "ada"), (0, String::new()));
}

#[test]
fn dco_does_not_exempt_a_dependabot_commit_that_a_person_committed() {
    let dir = PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join("dco-committer");
    if dir.exists() {
        fs::remove_dir_all(&dir).expect("the old scratch directory is removed");
    }
    fs::create_dir_all(&dir).expect("a scratch directory");
    git(&dir, &["init", "--quiet"], None);
    let human = ("Ada Lovelace", "ada@example.test");
    let sign_off = "Signed-off-by: Ada Lovelace <ada@example.test>";
    let base = commit(&dir, human, &format!("chore: base\n\n{sign_off}"));
    let bump = commit_by(&dir, DEPENDABOT_AUTHOR, GITHUB, "chore(deps): bump a crate");
    assert_eq!(dco(&dir, &base, &bump, DEPENDABOT), (0, String::new()));

    git(&dir, &["reset", "--quiet", "--hard", &base], None);
    let amended = commit_by(&dir, DEPENDABOT_AUTHOR, human, "chore(deps): bump a crate");
    let (status, out) = dco(&dir, &base, &amended, DEPENDABOT);
    assert_eq!(status, 1, "{out}");
    assert!(out.contains(&amended), "{out}");

    for committer in [
        ("GitHub", "mallory@example.test"),
        ("Mallory", "noreply@github.com"),
        ("GitHub Actions", "noreply@github.com"),
    ] {
        git(&dir, &["reset", "--quiet", "--hard", &base], None);
        let forged = commit_by(&dir, DEPENDABOT_AUTHOR, committer, "chore(deps): bump");
        let (status, out) = dco(&dir, &base, &forged, DEPENDABOT);
        assert_eq!(status, 1, "committer {committer:?}: {out}");
    }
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
fn the_changelog_names_every_entry_that_check_reads() {
    let changelog = read("CHANGELOG.md");
    let line = changelog
        .lines()
        .find(|line| line.contains("`check` reads the owned entries"))
        .expect("a line that says what check reads");
    for owned in glemo_vectors::OWNED {
        assert!(
            line.contains(&format!("`{owned}`")),
            "the CHANGELOG does not name `{owned}` among the entries that check reads"
        );
    }
    assert!(line.contains("not `LICENSE`"), "{line}");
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

type Jobs = Vec<(String, Vec<String>)>;

fn ci_jobs() -> Jobs {
    let ci = read(".github/workflows/ci.yml");
    let mut jobs: Vec<(String, Vec<String>, Vec<String>)> = Vec::new();
    let mut in_targets = false;
    for line in ci[ci.find("\njobs:\n").expect("the jobs")..]
        .lines()
        .skip(2)
    {
        if let Some(name) = line
            .strip_prefix("  ")
            .and_then(|rest| rest.strip_suffix(':'))
            .filter(|name| !name.starts_with(' '))
        {
            jobs.push((name.to_owned(), Vec::new(), Vec::new()));
            continue;
        }
        let Some((_, commands, targets)) = jobs.last_mut() else {
            continue;
        };
        let line = line.trim();
        if line == "target:" {
            in_targets = true;
            continue;
        }
        if in_targets {
            if let Some(target) = line.strip_prefix("- ") {
                targets.push(target.to_owned());
                continue;
            }
            in_targets = false;
        }
        if let Some(command) = line.strip_prefix("run: ") {
            if command.starts_with("cargo ") && !command.starts_with("cargo install ") {
                commands.push(command.to_owned());
            }
        }
    }
    jobs.into_iter()
        .map(|(name, commands, targets)| {
            let expanded = commands
                .iter()
                .flat_map(|command| {
                    if command.contains("\"$TARGET\"") {
                        targets
                            .iter()
                            .map(|target| command.replace("\"$TARGET\"", target))
                            .collect()
                    } else {
                        vec![command.clone()]
                    }
                })
                .collect();
            (name, expanded)
        })
        .collect()
}

fn without_environment(line: &str) -> &str {
    let mut rest = line.trim();
    while let Some(eq) = rest.find('=') {
        let name = &rest[..eq];
        if name.is_empty() || !name.bytes().all(|b| b.is_ascii_uppercase() || b == b'_') {
            break;
        }
        let value = &rest[eq + 1..];
        let end = match value.strip_prefix('"') {
            Some(quoted) => quoted.find('"').map(|at| at + 2),
            None => value.find(' '),
        };
        let Some(end) = end else {
            break;
        };
        rest = value[end..].trim_start();
    }
    rest
}

fn documented_checks() -> Jobs {
    let text = read("CONTRIBUTING.md");
    let checks = &text[text.find("## Checks").expect("the checks section")..];
    let block = &checks[checks.find("```sh\n").expect("a shell block") + "```sh\n".len()..];
    let block = &block[..block.find("```").expect("the end of the block")];
    let mut jobs: Jobs = Vec::new();
    for line in block.lines() {
        if let Some(header) = line.strip_prefix("# ") {
            let name = header.split([':', ' ']).next().unwrap_or(header);
            jobs.push((name.to_owned(), Vec::new()));
        } else if let Some((_, commands)) = jobs.last_mut() {
            let command = without_environment(line);
            if command.starts_with("cargo ") {
                commands.push(command.to_owned());
            }
        }
    }
    jobs
}

#[test]
fn contributing_lists_the_commands_of_every_ci_job_in_order() {
    let ci: Jobs = ci_jobs()
        .into_iter()
        .filter(|(name, _)| name != "required")
        .collect();
    let documented = documented_checks();
    let names = |jobs: &Jobs| {
        jobs.iter()
            .map(|(name, _)| name.clone())
            .collect::<Vec<_>>()
    };
    assert_eq!(names(&documented), names(&ci));
    for ((name, in_ci), (_, in_contributing)) in ci.iter().zip(&documented) {
        if name == "kani" || name == "fuzz-smoke" {
            continue;
        }
        assert_eq!(in_contributing, in_ci, "{name}");
    }
}

const FUZZ_TARGETS: [&str; 7] = [
    "disclosures",
    "envelope",
    "json_jcs",
    "kb_jwt",
    "status_list",
    "trust_bundle",
    "verify_receipt",
];

fn run_seed(tree: &Path, args: &[&Path]) -> std::process::Output {
    Command::new("sh")
        .arg(tree.join("fuzz/seed.sh"))
        .args(args)
        .current_dir(tree)
        .output()
        .expect("sh starts")
}

fn seed(tree: &Path) {
    let output = run_seed(tree, &[]);
    assert!(
        output.status.success(),
        "fuzz/seed.sh: {}",
        String::from_utf8_lossy(&output.stderr)
    );
}

/// A tree with only the files `fuzz/seed.sh` reads, copied from the working tree, as in a fresh checkout: no
/// `fuzz/corpus` and no `fuzz/seeds`.
fn seed_tree(name: &str) -> PathBuf {
    let root = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../..");
    let tree = PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join(name);
    if tree.exists() {
        fs::remove_dir_all(&tree).expect("the old scratch directory is removed");
    }
    fs::create_dir_all(tree.join("fuzz")).expect("a scratch directory");
    fs::copy(root.join("fuzz/seed.sh"), tree.join("fuzz/seed.sh")).expect("fuzz/seed.sh is copied");
    for path in ["fuzz/fuzz_targets", "vectors"] {
        let status = Command::new("cp")
            .arg("-R")
            .arg(root.join(path))
            .arg(tree.join(path))
            .status()
            .expect("cp starts");
        assert!(status.success(), "cp -R {path}");
    }
    tree
}

fn corpus_entries(tree: &Path) -> Vec<(String, Option<String>)> {
    FUZZ_TARGETS
        .iter()
        .map(|target| {
            let kept = tree.join("fuzz/corpus").join(target).join("found-earlier");
            ((*target).to_owned(), fs::read_to_string(kept).ok())
        })
        .collect()
}

#[test]
fn the_seed_script_creates_every_directory_the_fuzz_commands_name_in_a_fresh_checkout() {
    let tree = seed_tree("seed");
    let mut targets: Vec<String> = fs::read_dir(tree.join("fuzz/fuzz_targets"))
        .expect("fuzz/fuzz_targets")
        .map(|entry| {
            let path = entry.expect("a directory entry").path();
            path.file_stem()
                .and_then(|stem| stem.to_str())
                .expect("a UTF-8 file name")
                .to_owned()
        })
        .collect();
    targets.sort();
    assert_eq!(targets, FUZZ_TARGETS);
    assert!(!tree.join("fuzz/corpus").exists());
    assert!(!tree.join("fuzz/seeds").exists());

    seed(&tree);
    for target in FUZZ_TARGETS {
        let seeds = tree.join("fuzz/seeds").join(target);
        assert!(
            fs::read_dir(&seeds)
                .unwrap_or_else(|_| panic!("fuzz/seeds/{target}"))
                .next()
                .is_some(),
            "fuzz/seeds/{target} is empty"
        );
        let corpus = tree.join("fuzz/corpus").join(target);
        assert!(corpus.is_dir(), "fuzz/corpus/{target} does not exist");
        fs::write(corpus.join("found-earlier"), target).expect("a corpus entry");
    }

    seed(&tree);
    for (target, kept) in corpus_entries(&tree) {
        assert_eq!(
            kept,
            Some(target.clone()),
            "fuzz/corpus/{target} lost an entry"
        );
    }
}

#[test]
fn the_seed_script_refuses_to_write_seeds_into_the_working_corpus() {
    let tree = seed_tree("seed-refuse");
    seed(&tree);
    for target in FUZZ_TARGETS {
        fs::write(
            tree.join("fuzz/corpus").join(target).join("found-earlier"),
            target,
        )
        .expect("a corpus entry");
    }
    let expected = corpus_entries(&tree);
    let absolute = tree.join("fuzz/corpus");
    let refused: [&Path; 5] = [
        Path::new("fuzz/corpus"),
        &absolute,
        Path::new("fuzz/corpus/envelope"),
        Path::new("fuzz/seeds/../corpus/"),
        Path::new("fuzz/corpus/new/inner"),
    ];
    for argument in refused {
        let output = run_seed(&tree, &[argument]);
        assert!(
            !output.status.success(),
            "fuzz/seed.sh {} was accepted",
            argument.display()
        );
        assert!(
            String::from_utf8_lossy(&output.stderr).contains("fuzz/corpus"),
            "fuzz/seed.sh {}: {}",
            argument.display(),
            String::from_utf8_lossy(&output.stderr)
        );
        assert_eq!(corpus_entries(&tree), expected, "{}", argument.display());
        assert!(!tree.join("fuzz/corpus/new").exists());
    }

    let output = run_seed(&tree, &[Path::new("fuzz/corpus-seeds")]);
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    for target in FUZZ_TARGETS {
        assert!(tree.join("fuzz/corpus-seeds").join(target).is_dir());
    }
    assert_eq!(corpus_entries(&tree), expected);
}

#[test]
fn seed_refuses_a_path_that_resolves_into_the_working_corpus() {
    let tree = seed_tree("seed-resolve");
    seed(&tree);
    for target in FUZZ_TARGETS {
        fs::write(
            tree.join("fuzz/corpus").join(target).join("found-earlier"),
            target,
        )
        .expect("a corpus entry");
    }
    let expected = corpus_entries(&tree);
    let refused = [
        "fuzz/new/../corpus",
        "fuzz/new/../corpus/",
        "fuzz/new/../corpus/envelope",
        "fuzz/new/.././corpus",
        "fuzz/new/../../fuzz/corpus",
        "fuzz/a/b/../../corpus/new",
        "./fuzz/./new/../corpus",
    ];
    for argument in refused {
        let output = run_seed(&tree, &[Path::new(argument)]);
        assert_eq!(output.status.code(), Some(64), "fuzz/seed.sh {argument}");
        assert!(
            String::from_utf8_lossy(&output.stderr).contains("fuzz/corpus"),
            "fuzz/seed.sh {argument}: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        assert_eq!(corpus_entries(&tree), expected, "{argument}");
        for created in ["fuzz/new", "fuzz/a", "fuzz/corpus/new"] {
            assert!(!tree.join(created).exists(), "{argument} created {created}");
        }
    }

    let output = run_seed(&tree, &[Path::new("fuzz/new/../elsewhere")]);
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    for target in FUZZ_TARGETS {
        assert!(tree.join("fuzz/elsewhere").join(target).is_dir());
    }
    assert!(!tree.join("fuzz/new").exists());
    assert_eq!(corpus_entries(&tree), expected);
}

#[test]
fn tv_r_readme_names_step_8() {
    let readme = read("vectors/TV-R/README.md");
    assert!(
        readme.contains("step 8"),
        "vectors/TV-R/README.md does not name step 8 of the verification algorithm"
    );
}

#[test]
fn tv_p_readme_names_steps_8_and_9_and_the_options_of_a_key_binding() {
    let readme = read("vectors/TV-P/README.md");
    for needle in [
        "step 8",
        "step 9",
        "P-001",
        "P-013",
        "expected_aud",
        "expected_nonce",
        "holder/key-binding",
    ] {
        assert!(
            readme.contains(needle),
            "vectors/TV-P/README.md does not name {needle}"
        );
    }
    assert!(read("vectors/README.md").contains("TV-P"));
}

/// The names of the six fixtures that became TV-P vectors, written in two pieces so that this file does not hold them.
fn moved_fixtures() -> Vec<String> {
    [
        ("disclosure-", "digest-not-in-payload"),
        ("disclosure-", "repeated"),
        ("disclosure-", "name-collision"),
        ("disclosure-", "short-salt"),
        ("holder-bound-", "receipt-without-key-binding"),
        ("holder-bound-", "receipt-as-audience"),
    ]
    .iter()
    .map(|(head, tail)| format!("{head}{tail}"))
    .collect()
}

fn names_a_moved_fixture(path: &Path, names: &[String], offenders: &mut Vec<String>) {
    let skipped = [
        "target",
        ".git",
        ".overdrive",
        "corpus",
        "seeds",
        "artifacts",
        "coverage",
    ];
    if path
        .file_name()
        .is_some_and(|name| skipped.iter().any(|skip| name == *skip))
    {
        return;
    }
    if path.is_dir() {
        for entry in fs::read_dir(path).expect("a readable directory") {
            names_a_moved_fixture(&entry.expect("an entry").path(), names, offenders);
        }
        return;
    }
    let Ok(text) = fs::read(path).map(String::from_utf8) else {
        return;
    };
    let Ok(text) = text else { return };
    for name in names {
        if text.contains(name.as_str()) || path.to_string_lossy().contains(name.as_str()) {
            offenders.push(format!("{} names {name}", path.display()));
        }
    }
}

#[test]
fn nothing_points_at_a_fixture_that_became_a_vector() {
    let root = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../..");
    let names = moved_fixtures();
    let mut offenders = Vec::new();
    for entry in fs::read_dir(&root).expect("the root of the repository") {
        let path = entry.expect("an entry").path();
        names_a_moved_fixture(&path, &names, &mut offenders);
    }
    assert!(offenders.is_empty(), "{offenders:#?}");
}

#[test]
fn the_seed_script_seeds_the_presentation_receipts_and_their_key_binding_tokens() {
    let tree = seed_tree("seed-presentations");
    seed(&tree);
    let entries = |target: &str| -> Vec<PathBuf> {
        fs::read_dir(tree.join("fuzz/seeds").join(target))
            .unwrap_or_else(|_| panic!("fuzz/seeds/{target}"))
            .map(|entry| entry.expect("an entry").path())
            .collect()
    };
    let receipts = 45 + 13 + 1;
    assert!(
        entries("envelope").len() >= receipts,
        "the receipt seeds did not shrink: {}",
        entries("envelope").len()
    );
    assert!(entries("verify_receipt").len() >= receipts);

    let vectors = tree.join("vectors/TV-P");
    let carried = |id: &str| -> Option<String> {
        let receipt: serde_json::Value = serde_json::from_slice(
            &fs::read(vectors.join(id).join("input/receipt.json")).expect("a receipt"),
        )
        .expect("JSON");
        receipt["signatures"][0]["header"]["kb_jwt"]
            .as_str()
            .map(str::to_owned)
    };
    let seeded: BTreeSet<String> = entries("kb_jwt")
        .iter()
        .filter_map(|path| fs::read_to_string(path).ok())
        .collect();
    for id in ["P-007", "P-010"] {
        let token = carried(id).unwrap_or_else(|| panic!("{id} carries a kb_jwt"));
        assert!(seeded.contains(&token), "the kb_jwt of {id} is a seed");
    }
    for id in ["P-001", "P-011"] {
        assert!(carried(id).is_none(), "{id} has no kb_jwt");
    }
    assert!(
        entries("kb_jwt").len() >= 2 + 2 + 2,
        "the two RFC tokens, the two structured seeds and the tokens of the vectors"
    );
    let from_rfc = seeded
        .iter()
        .filter(|text| text.starts_with("eyJhbGciOiAiRVMyNTYi"))
        .count();
    assert_eq!(from_rfc, 2, "the seeds of RFC 9901 are kept");
}

#[test]
fn the_seed_script_seeds_the_status_list_target_with_a_compact_and_a_general_token() {
    use glemo_formats::status_list::{StatusListToken, TokenForm};
    let tree = seed_tree("seed-status-list");
    seed(&tree);
    let seeds: Vec<Vec<u8>> = fs::read_dir(tree.join("fuzz/seeds/status_list"))
        .expect("fuzz/seeds/status_list")
        .map(|entry| fs::read(entry.expect("an entry").path()).expect("a seed"))
        .collect();
    let forms: BTreeSet<&str> = seeds
        .iter()
        .filter_map(|seed| StatusListToken::parse(seed).ok())
        .map(|token| match token.form() {
            TokenForm::Compact => "compact",
            TokenForm::General => "general",
            _ => "other",
        })
        .collect();
    assert_eq!(forms, BTreeSet::from(["compact", "general"]));
    assert!(
        seeds.iter().any(|seed| StatusListToken::parse(seed)
            .and_then(|token| token.inflate())
            .is_ok_and(|list| list.entries() == 1_048_576)),
        "a seed holds the two-bit list of Appendix C.2 of the draft"
    );
    assert!(
        seeds
            .iter()
            .any(|seed| StatusListToken::parse(seed).is_err()),
        "a seed is a near miss that the parser refuses"
    );
}

#[test]
fn the_seed_script_seeds_the_status_list_target_with_every_token_of_tv_s() {
    use glemo_formats::status_list::{StatusListToken, TokenForm};
    let tree = seed_tree("seed-status-vectors");
    seed(&tree);
    let seeds: BTreeSet<Vec<u8>> = fs::read_dir(tree.join("fuzz/seeds/status_list"))
        .expect("fuzz/seeds/status_list")
        .map(|entry| fs::read(entry.expect("an entry").path()).expect("a seed"))
        .collect();
    let root = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../vectors/TV-S");
    let mut compact = 0;
    let mut tokens = BTreeSet::new();
    for number in 1..=26 {
        let input = root.join(format!("S-{number:03}/input"));
        let token = fs::read(input.join("status-list.json"))
            .or_else(|_| fs::read(input.join("status-list.jwt")))
            .expect("a token of the vector");
        assert!(seeds.contains(&token), "S-{number:03} is a seed");
        let parsed = StatusListToken::parse(&token);
        if let Ok(parsed) = &parsed {
            compact += usize::from(parsed.form() == TokenForm::Compact);
            let entries = if number == 20 { 131_072 } else { 262_144 };
            assert_eq!(parsed.inflate().expect("a list").entries(), entries);
        }
        tokens.insert(token);
    }
    assert_eq!(
        tokens.len(),
        15,
        "eleven vectors reuse the token of another: S-004, S-006, S-007, S-014, S-015, S-016, S-018, S-019, S-022, S-023, S-025"
    );
    assert_eq!(
        compact, 1,
        "one compact token parses: S-009, and S-017 does not"
    );
    let refused = tokens
        .iter()
        .filter(|token| StatusListToken::parse(token).is_err())
        .count();
    assert_eq!(
        refused, 2,
        "S-010 is refused by the parser, its bits are not 2, and so is S-017, a compact token that declares a policy"
    );
}

#[test]
fn tv_s_readme_names_the_inputs_the_options_and_the_pattern_of_the_entries() {
    let readme = read("vectors/TV-S/README.md");
    for needle in [
        "S-001",
        "S-010",
        "status-list.json",
        "status-list.jwt",
        "accept_suspended",
        "status_max_age",
        "require_status",
        "262,144",
        "(j mod 3) + 1",
        "miniz_oxide",
        "byte for byte",
    ] {
        assert!(
            readme.contains(needle),
            "vectors/TV-S/README.md does not name {needle}"
        );
    }
    assert!(read("vectors/README.md").contains("TV-S"));
}

fn link(target: &Path, at: &Path) {
    std::os::unix::fs::symlink(target, at).unwrap_or_else(|e| panic!("{}: {e}", at.display()));
}

fn seeded_tree_with_corpus_entries(name: &str) -> (PathBuf, Vec<(String, Option<String>)>) {
    let tree = seed_tree(name);
    seed(&tree);
    for target in FUZZ_TARGETS {
        fs::write(
            tree.join("fuzz/corpus").join(target).join("found-earlier"),
            target,
        )
        .expect("a corpus entry");
    }
    let expected = corpus_entries(&tree);
    (tree, expected)
}

fn assert_refused(tree: &Path, argument: &Path, expected: &[(String, Option<String>)]) {
    let output = run_seed(tree, &[argument]);
    assert_eq!(
        output.status.code(),
        Some(64),
        "fuzz/seed.sh {}: {}",
        argument.display(),
        String::from_utf8_lossy(&output.stderr)
    );
    assert_eq!(corpus_entries(tree), expected, "{}", argument.display());
}

#[test]
fn seed_refuses_a_symbolic_link_that_leads_into_the_working_corpus() {
    let (tree, expected) = seeded_tree_with_corpus_entries("seed-link");
    link(Path::new("corpus"), &tree.join("fuzz/alias"));
    link(Path::new("fuzz"), &tree.join("fuzz-alias"));
    link(Path::new("alias/envelope"), &tree.join("fuzz/deep"));
    for argument in [
        "fuzz/alias",
        "fuzz/alias/",
        "fuzz/new/../alias",
        "fuzz/deep",
        "fuzz-alias/corpus",
        "fuzz-alias/new/../corpus",
        "fuzz-alias/../fuzz/new/../alias",
    ] {
        assert_refused(&tree, Path::new(argument), &expected);
    }
    assert!(!tree.join("fuzz/new").exists());
}

#[test]
fn seed_refuses_an_outside_path_that_reaches_the_working_corpus_through_a_symbolic_link() {
    let (tree, expected) = seeded_tree_with_corpus_entries("seed-outside");
    let outside = PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join("seed-outside-links");
    if outside.exists() {
        fs::remove_dir_all(&outside).expect("the old scratch directory is removed");
    }
    fs::create_dir_all(&outside).expect("a scratch directory");
    link(&tree, &outside.join("repository"));
    for argument in [
        outside.join("repository/fuzz/corpus"),
        outside.join("nope/../repository/fuzz/corpus"),
        outside.join("nope/../repository/fuzz/new/../corpus/envelope"),
    ] {
        assert_refused(&tree, &argument, &expected);
    }
    assert!(!outside.join("nope").exists());
}

#[test]
fn seed_writes_only_to_the_path_it_compared_and_still_accepts_a_new_directory() {
    let (tree, expected) = seeded_tree_with_corpus_entries("seed-accept");
    fs::create_dir_all(tree.join("fuzz/real")).expect("a directory");
    link(Path::new("real"), &tree.join("fuzz/linked"));
    for argument in ["fuzz/new/../elsewhere", "fuzz/linked/nested/../seeds"] {
        let output = run_seed(&tree, &[Path::new(argument)]);
        assert!(
            output.status.success(),
            "fuzz/seed.sh {argument}: {}",
            String::from_utf8_lossy(&output.stderr)
        );
    }
    for target in FUZZ_TARGETS {
        assert!(tree.join("fuzz/elsewhere").join(target).is_dir());
        assert!(tree.join("fuzz/real/seeds").join(target).is_dir());
    }
    assert!(!tree.join("fuzz/new").exists());
    assert!(!tree.join("fuzz/real/nested").exists());
    assert_eq!(corpus_entries(&tree), expected);
}

#[test]
fn seed_stops_at_a_symbolic_link_that_loops() {
    let (tree, expected) = seeded_tree_with_corpus_entries("seed-loop");
    link(Path::new("loop"), &tree.join("fuzz/loop"));
    let output = run_seed(&tree, &[Path::new("fuzz/loop/seeds")]);
    assert_eq!(output.status.code(), Some(64));
    assert_eq!(corpus_entries(&tree), expected);
}

fn working_corpus_in_store(name: &str) -> PathBuf {
    let tree = seed_tree(name);
    let kept = tree.join("store/envelope");
    fs::create_dir_all(&kept).expect("a directory");
    fs::write(kept.join("found-earlier"), "envelope").expect("a corpus entry");
    link(Path::new("../store/envelope"), &tree.join("fuzz/corpus"));
    tree
}

#[test]
fn seed_refuses_a_directory_whose_target_is_the_working_corpus() {
    let tree = working_corpus_in_store("seed-store");
    let output = run_seed(&tree, &[Path::new("store")]);
    assert_eq!(
        output.status.code(),
        Some(64),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(String::from_utf8_lossy(&output.stderr).contains("fuzz/corpus"));
    assert_eq!(
        fs::read_to_string(tree.join("store/envelope/found-earlier")).ok(),
        Some("envelope".to_owned())
    );
}

#[test]
fn seed_refuses_a_directory_that_holds_the_working_corpus() {
    let tree = seed_tree("seed-holds");
    let held = tree.join("fuzz/seeds/envelope/inner");
    fs::create_dir_all(&held).expect("a directory");
    fs::write(held.join("found-earlier"), "inner").expect("a corpus entry");
    link(Path::new("seeds/envelope/inner"), &tree.join("fuzz/corpus"));
    for argument in ["fuzz/seeds", "fuzz/seeds/", "fuzz/seeds/envelope/.."] {
        let output = run_seed(&tree, &[Path::new(argument)]);
        assert_eq!(
            output.status.code(),
            Some(64),
            "fuzz/seed.sh {argument}: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        assert_eq!(
            fs::read_to_string(held.join("found-earlier")).ok(),
            Some("inner".to_owned()),
            "{argument}"
        );
    }
}

#[test]
fn seed_refuses_a_directory_that_a_corpus_target_links_to() {
    let tree = seed_tree("seed-target-link");
    let kept = tree.join("elsewhere/envelope");
    fs::create_dir_all(&kept).expect("a directory");
    fs::write(kept.join("found-earlier"), "envelope").expect("a corpus entry");
    fs::create_dir_all(tree.join("fuzz/corpus")).expect("a directory");
    link(
        Path::new("../../elsewhere/envelope"),
        &tree.join("fuzz/corpus/envelope"),
    );
    let output = run_seed(&tree, &[Path::new("elsewhere")]);
    assert_eq!(
        output.status.code(),
        Some(64),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert_eq!(
        fs::read_to_string(kept.join("found-earlier")).ok(),
        Some("envelope".to_owned())
    );
}

/// On a case-sensitive filesystem, as on CI, `fuzz/Corpus` is another directory and must be accepted. Only on a
/// case-insensitive one, where it is the working corpus, does the second branch run and require a refusal.
#[test]
fn seed_accepts_a_differently_cased_directory_on_a_case_sensitive_filesystem() {
    let tree = seed_tree("seed-case");
    seed(&tree);
    let expected = corpus_entries(&tree);
    let same_directory = tree.join("fuzz/Corpus").exists();
    let output = run_seed(&tree, &[Path::new("fuzz/Corpus")]);
    if same_directory {
        assert_eq!(output.status.code(), Some(64));
        assert_eq!(corpus_entries(&tree), expected);
    } else {
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        assert!(tree.join("fuzz/corpus").is_dir());
    }
}

fn files_under(dir: &Path) -> Vec<PathBuf> {
    let mut files = Vec::new();
    let Ok(entries) = fs::read_dir(dir) else {
        return files;
    };
    for entry in entries {
        let path = entry.expect("a directory entry").path();
        if fs::symlink_metadata(&path).expect("metadata").is_dir() {
            files.extend(files_under(&path));
        } else {
            files.push(path);
        }
    }
    files.sort();
    files
}

fn snapshot(dir: &Path) -> Vec<(PathBuf, Vec<u8>)> {
    files_under(dir)
        .into_iter()
        .map(|path| {
            let bytes = fs::read(&path).unwrap_or_default();
            (path, bytes)
        })
        .collect()
}

#[test]
fn seed_refuses_the_working_corpus_in_a_fresh_checkout() {
    for argument in ["fuzz/corpus", "fuzz/new/../corpus", "fuzz/corpus/envelope"] {
        let tree = seed_tree("seed-fresh");
        assert!(!tree.join("fuzz/corpus").exists());
        let output = run_seed(&tree, &[Path::new(argument)]);
        assert_eq!(
            output.status.code(),
            Some(64),
            "fuzz/seed.sh {argument}: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        assert!(
            String::from_utf8_lossy(&output.stderr).contains("fuzz/corpus"),
            "fuzz/seed.sh {argument}: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        assert_eq!(
            files_under(&tree.join("fuzz/corpus")),
            Vec::<PathBuf>::new(),
            "fuzz/seed.sh {argument} wrote into the working corpus"
        );
        assert!(!tree.join("fuzz/seeds").exists(), "{argument}");
        assert!(!tree.join("fuzz/new").exists(), "{argument}");
    }
}

fn store_seeded_by_the_script(name: &str) -> PathBuf {
    let tree = seed_tree(name);
    let output = run_seed(&tree, &[Path::new("store")]);
    assert!(
        output.status.success(),
        "fuzz/seed.sh store: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    tree
}

#[test]
fn seed_refuses_a_seed_directory_that_a_working_target_links_below() {
    for seeded_first in [false, true] {
        let tree = if seeded_first {
            store_seeded_by_the_script("seed-link-below")
        } else {
            seed_tree("seed-link-below")
        };
        let kept = tree.join("store/envelope/inner");
        fs::create_dir_all(&kept).expect("a directory");
        fs::write(kept.join("found-earlier"), "envelope").expect("a corpus entry");
        fs::create_dir_all(tree.join("fuzz/corpus")).expect("a directory");
        let at = tree.join("fuzz/corpus/envelope");
        if at.exists() {
            fs::remove_dir_all(&at).expect("the working target is removed");
        }
        link(Path::new("../../store/envelope/inner"), &at);
        let output = run_seed(&tree, &[Path::new("store")]);
        assert_eq!(
            output.status.code(),
            Some(64),
            "seeded first: {seeded_first}: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        assert_eq!(
            fs::read_to_string(kept.join("found-earlier")).ok(),
            Some("envelope".to_owned()),
            "seeded first: {seeded_first}"
        );
    }
}

#[test]
fn seed_refuses_a_seed_directory_that_a_working_target_links_at() {
    for seeded_first in [false, true] {
        let tree = if seeded_first {
            store_seeded_by_the_script("seed-link-at")
        } else {
            seed_tree("seed-link-at")
        };
        let kept = tree.join("store/envelope");
        fs::create_dir_all(&kept).expect("a directory");
        fs::write(kept.join("found-earlier"), "json_jcs").expect("a corpus entry");
        fs::create_dir_all(tree.join("fuzz/corpus")).expect("a directory");
        let at = tree.join("fuzz/corpus/json_jcs");
        if at.exists() {
            fs::remove_dir_all(&at).expect("the working target is removed");
        }
        link(Path::new("../../store/envelope"), &at);
        let output = run_seed(&tree, &[Path::new("store")]);
        assert_eq!(
            output.status.code(),
            Some(64),
            "seeded first: {seeded_first}: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        assert_eq!(
            fs::read_to_string(kept.join("found-earlier")).ok(),
            Some("json_jcs".to_owned()),
            "seeded first: {seeded_first}"
        );
    }
}

#[test]
fn seed_refuses_a_non_empty_directory_it_did_not_create_and_leaves_it_untouched() {
    let tree = seed_tree("seed-unmarked");
    let mine = tree.join("fuzz/mine");
    fs::create_dir_all(mine.join("envelope")).expect("a directory");
    fs::write(mine.join("envelope/keep"), "keep").expect("a file");
    fs::write(mine.join("notes"), "notes").expect("a file");
    let previous = tree.join("fuzz/seeds/envelope");
    fs::create_dir_all(&previous).expect("a directory");
    fs::write(previous.join("receipt-1.json"), "{}").expect("a seed of the previous script");
    let before = (snapshot(&mine), snapshot(&tree.join("fuzz/seeds")));

    for argument in [Some("fuzz/mine"), Some("fuzz/mine/"), None] {
        let args: Vec<&Path> = argument.iter().map(Path::new).collect();
        let output = run_seed(&tree, &args);
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert_eq!(output.status.code(), Some(64), "{argument:?}: {stderr}");
        let named = argument.map_or("fuzz/seeds", |a| a.trim_end_matches('/'));
        assert!(stderr.contains(named), "{argument:?}: {stderr}");
        assert_eq!(stderr.lines().count(), 1, "{argument:?}: {stderr}");
        assert_eq!(
            (snapshot(&mine), snapshot(&tree.join("fuzz/seeds"))),
            before,
            "{argument:?}"
        );
        for target in FUZZ_TARGETS {
            if target != "envelope" {
                assert!(!mine.join(target).exists(), "{argument:?} created {target}");
            }
        }
    }

    let empty = tree.join("fuzz/empty");
    fs::create_dir_all(&empty).expect("a directory");
    let output = run_seed(&tree, &[Path::new("fuzz/empty")]);
    assert!(
        output.status.success(),
        "fuzz/seed.sh fuzz/empty: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    for target in FUZZ_TARGETS {
        assert!(empty.join(target).is_dir(), "fuzz/empty/{target}");
    }
}

#[test]
fn seed_reseeds_a_directory_it_created() {
    let tree = seed_tree("seed-reseed");
    for argument in [None, Some("fuzz/mine")] {
        let args: Vec<&Path> = argument.iter().map(Path::new).collect();
        let dir = tree.join(argument.unwrap_or("fuzz/seeds"));
        let output = run_seed(&tree, &args);
        assert!(
            output.status.success(),
            "{argument:?}: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        let first = snapshot(&dir);
        for target in FUZZ_TARGETS {
            fs::write(dir.join(target).join("stale"), target).expect("a stale seed");
        }
        let output = run_seed(&tree, &args);
        assert!(
            output.status.success(),
            "{argument:?} again: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        assert_eq!(snapshot(&dir), first, "{argument:?}");
    }
}

#[test]
fn seed_refuses_a_target_of_its_own_directory_that_is_a_symbolic_link() {
    let tree = seed_tree("seed-own-link");
    let output = run_seed(&tree, &[Path::new("fuzz/mine")]);
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let elsewhere = tree.join("elsewhere");
    fs::create_dir_all(&elsewhere).expect("a directory");
    fs::write(elsewhere.join("keep"), "keep").expect("a file");
    fs::remove_dir_all(tree.join("fuzz/mine/envelope")).expect("the seed target is removed");
    link(
        Path::new("../../elsewhere"),
        &tree.join("fuzz/mine/envelope"),
    );
    let output = run_seed(&tree, &[Path::new("fuzz/mine")]);
    assert_eq!(
        output.status.code(),
        Some(64),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert_eq!(
        fs::read_to_string(elsewhere.join("keep")).ok(),
        Some("keep".to_owned())
    );
    assert!(
        fs::symlink_metadata(tree.join("fuzz/mine/envelope"))
            .expect("the link")
            .file_type()
            .is_symlink()
    );
}
