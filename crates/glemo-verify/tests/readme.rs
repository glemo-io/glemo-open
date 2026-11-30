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

struct Run {
    code: i32,
    stdout: String,
}

fn runs_of(heading: &str) -> Vec<Run> {
    let readme = fs::read_to_string(root().join("README.md")).expect("README.md");
    let section = &readme[readme
        .find(&format!("\n## {heading}\n"))
        .unwrap_or_else(|| panic!("a section {heading}"))..];
    let block = &section[section.find("```sh\n").expect("a shell block") + "```sh\n".len()..];
    let block = block[..block.find("```").expect("the end of the block")].replace(" \\\n", " ");
    let mut lines = block.lines().filter(|line| !line.trim().is_empty());
    let mut runs = Vec::new();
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
        runs.push(Run {
            code: expected,
            stdout: String::from_utf8_lossy(&output.stdout).into_owned(),
        });
    }
    runs
}

fn quick_start() -> Vec<Run> {
    runs_of("Quick start")
}

fn presentation() -> Vec<Run> {
    runs_of("Verifying a presentation")
}

#[test]
fn the_quick_start_runs_as_written() {
    let codes: Vec<i32> = quick_start().iter().map(|run| run.code).collect();
    assert_eq!(codes, [0, 0, 1]);
}

#[test]
fn quick_start_prints_what_the_readme_says() {
    let readme = fs::read_to_string(root().join("README.md")).expect("README.md");
    let runs = quick_start();
    assert_eq!(runs.len(), 3);
    let claims = [
        (1, "result: valid"),
        (2, "fail signature.0 E_SIG_INVALID"),
        (2, "result: invalid"),
    ];
    for (index, claim) in claims {
        assert!(
            readme.contains(&format!("`{claim}`")),
            "README.md does not say that the command prints `{claim}`"
        );
        assert!(
            runs[index].stdout.lines().any(|line| line.contains(claim)),
            "the command {} of the quick start does not print `{claim}`:\n{}",
            index + 1,
            runs[index].stdout
        );
    }
}

#[test]
fn the_presentation_example_runs_as_written_and_prints_what_the_readme_says() {
    let readme = fs::read_to_string(root().join("README.md")).expect("README.md");
    let runs = presentation();
    assert_eq!(runs.iter().map(|run| run.code).collect::<Vec<_>>(), [0, 1]);
    let claims = [
        (0, "pass key_binding"),
        (0, "result: valid"),
        (1, "fail key_binding E_KB_JWT"),
        (1, "result: invalid"),
    ];
    for (index, claim) in claims {
        assert!(
            readme.contains(&format!("`{claim}`")),
            "README.md does not say that the command prints `{claim}`"
        );
        assert!(
            runs[index]
                .stdout
                .lines()
                .any(|line| line.starts_with(claim)),
            "the command {} of the presentation example does not print `{claim}`:\n{}",
            index + 1,
            runs[index].stdout
        );
    }
}

#[test]
fn the_readme_and_the_changelog_say_that_the_verifier_runs_steps_1_to_9() {
    for file in ["README.md", "CHANGELOG.md"] {
        let text = fs::read_to_string(root().join(file)).expect("a text file");
        assert!(text.contains("steps 1 to 9"), "{file}");
        for stale in ["steps 1 to 8", "steps 1–8", "step 8, 15"] {
            assert!(!text.contains(stale), "{file} still says `{stale}`");
        }
    }
}

#[test]
fn the_readme_states_the_size_of_the_corpus_the_fuzz_targets_and_the_presentation_vectors() {
    let readme = fs::read_to_string(root().join("README.md")).expect("README.md");
    let vectors = ["TV-C", "TV-K", "TV-R", "TV-P", "TV-S", "fixtures"]
        .iter()
        .map(|suite| {
            fs::read_dir(root().join("vectors").join(suite))
                .expect("a suite")
                .filter(|entry| entry.as_ref().expect("an entry").path().is_dir())
                .count()
        })
        .sum::<usize>();
    assert_eq!(vectors, 81);
    for (suite, stated) in [
        ("TV-C", 5),
        ("TV-K", 7),
        ("TV-R", 45),
        ("TV-P", 13),
        ("TV-S", 10),
        ("fixtures", 1),
    ] {
        let counted = fs::read_dir(root().join("vectors").join(suite))
            .expect("a suite")
            .filter(|entry| entry.as_ref().expect("an entry").path().is_dir())
            .count();
        assert_eq!(counted, stated, "{suite}");
    }
    for stated in ["TV-C (5)", "TV-K (7)", "TV-R (45)", "TV-P (13", "TV-S (10"] {
        assert!(readme.contains(stated), "README.md does not say `{stated}`");
    }
    assert!(readme.contains("and one fixture"), "README.md");
    assert!(readme.contains("81 conformance vectors"), "README.md");
    assert!(
        readme.contains("TV-P"),
        "README.md names the presentation vectors"
    );
    let targets = fs::read_dir(root().join("fuzz/fuzz_targets"))
        .expect("the fuzz targets")
        .count();
    assert_eq!(targets, 7);
    assert!(readme.contains("seven `cargo-fuzz` targets"), "README.md");
    assert!(
        readme.contains(
            "All six targets ran for 10 minutes each on the code of this version, from those seeds, without a crash: 14,567,280 executions in all"
        ),
        "README.md says what ran on this code"
    );
    let sentence =
        "`status_list`, added after that run, ran for 60 seconds from its seeds without a crash: ";
    let at = readme
        .find(sentence)
        .expect("README.md says what the status_list target ran");
    assert!(
        leading_count(&readme[at + sentence.len()..]) > 0,
        "README.md gives the executions of the status_list run"
    );
    for stale in ["for 60 seconds each", "kb_jwt` ran for one minute"] {
        assert!(!readme.contains(stale), "README.md still says `{stale}`");
    }
}

/// The number written at the start of `text`, with its thousands separators, and no trailing comma of a list.
fn leading_count(text: &str) -> u64 {
    let digits: String = text
        .chars()
        .take_while(|c| c.is_ascii_digit() || *c == ',')
        .collect();
    digits
        .trim_end_matches(',')
        .replace(',', "")
        .parse()
        .unwrap_or_else(|_| panic!("a count at the start of `{text}`"))
}

#[test]
fn the_per_target_fuzz_counts_of_the_readme_are_every_target_once_and_add_up_to_the_total() {
    let readme = fs::read_to_string(root().join("README.md")).expect("README.md");
    let at = readme
        .find(" executions in all (")
        .expect("README.md gives the executions in all, then those of each target");
    let total = readme[..at]
        .split_whitespace()
        .next_back()
        .map(leading_count)
        .expect("a total before `executions in all`");
    let list = &readme[at + " executions in all (".len()..];
    let list = &list[..list.find(')').expect("the list of targets is closed")];
    let mut names: Vec<String> = fs::read_dir(root().join("fuzz/fuzz_targets"))
        .expect("the fuzz targets")
        .map(|entry| {
            let path = entry.expect("an entry").path();
            path.file_stem()
                .expect("a file name")
                .to_string_lossy()
                .into_owned()
        })
        .filter(|name| name != "status_list")
        .collect();
    names.sort();
    assert_eq!(names.len(), 6);
    let mut sum = 0;
    for name in &names {
        let label = format!("`{name}` ");
        assert_eq!(
            list.matches(&label).count(),
            1,
            "README.md states `{name}` once"
        );
        let after = &list[list.find(&label).expect("a target") + label.len()..];
        let count = leading_count(after);
        let stated = [
            ("disclosures", 726_423),
            ("envelope", 2_446_223),
            ("json_jcs", 2_728_903),
            ("kb_jwt", 8_324_328),
            ("trust_bundle", 191_447),
            ("verify_receipt", 149_956),
        ];
        assert!(
            stated.contains(&(name.as_str(), count)),
            "README.md gives {count} executions for `{name}`"
        );
        sum += count;
    }
    assert_eq!(total, 14_567_280);
    assert_eq!(sum, total, "the counts of the targets add up to the total");
    assert_eq!(
        list.matches('`').count(),
        2 * names.len(),
        "README.md names no other target: {list}"
    );
}

#[test]
fn the_readme_and_the_changelog_say_which_mutation_run_predates_step_9_and_give_the_run_over_step_9()
 {
    for file in ["README.md", "CHANGELOG.md"] {
        let text = fs::read_to_string(root().join(file)).expect("a text file");
        for needle in [
            "1374 mutants",
            "before step 9",
            "391 mutants",
            "299 caught, 0 missed, 0 timeouts, 92 unviable",
        ] {
            assert!(text.contains(needle), "{file} does not say `{needle}`");
        }
    }
}
