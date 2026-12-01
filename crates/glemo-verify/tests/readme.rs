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

fn status_lists() -> Vec<Run> {
    runs_of("Status lists")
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
fn the_rustdoc_of_verify_receipt_names_the_steps_that_the_readme_and_the_changelog_name() {
    let source = fs::read_to_string(root().join("crates/glemo-verify-core/src/receipt.rs"))
        .expect("the receipt module");
    let documentation: Vec<&str> = source
        .lines()
        .take_while(|line| !line.starts_with("pub fn verify_receipt"))
        .filter_map(|line| line.strip_prefix("/// "))
        .collect();
    let documentation = documentation.join(" ");
    for needle in [
        "Steps 1 to 10, 15 and 16 are verified",
        "step 16 is the result",
        "`invalid` when a check failed",
        "`indeterminate` when none failed and an input or a requirement is not met",
    ] {
        assert!(
            documentation.contains(needle),
            "the rustdoc does not say `{needle}`"
        );
    }
    assert!(
        !documentation.contains("Steps 1 to 10 and 15"),
        "{documentation}"
    );
    for file in ["README.md", "CHANGELOG.md"] {
        let text = fs::read_to_string(root().join(file)).expect("a text file");
        assert!(text.contains("steps 1 to 10, 15 and 16"), "{file}");
    }
}

#[test]
fn the_readme_and_the_changelog_say_that_the_verifier_runs_steps_1_to_10() {
    for file in ["README.md", "CHANGELOG.md"] {
        let text = fs::read_to_string(root().join(file)).expect("a text file");
        assert!(text.contains("steps 1 to 10, 15 and 16"), "{file}");
        for stale in [
            "steps 1 to 9",
            "steps 1 to 8",
            "steps 1–8",
            "step 8, 15",
            "Steps 10 to 14",
        ] {
            assert!(!text.contains(stale), "{file} still says `{stale}`");
        }
    }
}

#[test]
fn the_readme_does_not_list_status_lists_among_what_is_not_built() {
    let readme = fs::read_to_string(root().join("README.md")).expect("README.md");
    let status = readme
        .lines()
        .find(|line| line.starts_with("> **Status"))
        .expect("the status paragraph");
    assert!(status.contains("Steps 11 to 14"), "{status}");
    assert!(!status.contains("status lists"), "{status}");
    assert!(status.contains("a status list"), "{status}");
    assert!(status.contains("W_STATUS_UNKNOWN"), "{status}");
    assert!(status.contains("as of the date of the list"), "{status}");
    for stale in [
        "Inputs that a later version verifies (`--status-list`",
        "status lists and log inclusion are not verified yet",
        "`--status-list`, `--checkpoint`",
    ] {
        assert!(!readme.contains(stale), "README.md still says `{stale}`");
    }
}

#[test]
fn the_status_list_example_runs_as_written_and_prints_what_the_readme_says() {
    let readme = fs::read_to_string(root().join("README.md")).expect("README.md");
    let runs = status_lists();
    assert_eq!(
        runs.iter().map(|run| run.code).collect::<Vec<_>>(),
        [0, 1, 1, 0, 0, 0, 2, 0, 1, 0, 2]
    );
    let valid = "state: valid, as of 2026-11-01T14:00:00Z (1793541600)";
    let claims = [
        (0, valid),
        (0, "result: valid"),
        (1, "fail status E_STATUS_INVALID"),
        (1, "state: invalid, as of 2026-11-01T14:00:00Z (1793541600)"),
        (1, "result: invalid"),
        (2, "fail status E_STATUS_SUSPENDED"),
        (
            2,
            "state: suspended, as of 2026-11-01T14:00:00Z (1793541600)",
        ),
        (3, "warn status W_STATUS_SUSPENDED"),
        (3, "result: valid"),
        (4, "warn status_freshness W_STATUS_STALE"),
        (4, valid),
        (5, "warn status_freshness W_STATUS_STALE"),
        (6, "skipped status W_STATUS_UNKNOWN"),
        (6, "result: indeterminate"),
        (
            7,
            "state: entry 184635 is valid, as of 2026-11-01T14:00:00Z (1793541600)",
        ),
        (7, "list: https://status.glemo.io/receipts/2026-11/07"),
        (7, "pass status_token"),
        (8, "fail status E_STATUS_INVALID"),
        (
            8,
            "state: entry 184635 is invalid, as of 2026-11-01T14:00:00Z (1793541600)",
        ),
        (9, "pass status_token"),
        (9, "list: https://status.glemo.io/receipts/2026-11/07"),
        (
            9,
            "state: no entry was read, because no --idx was given: only the token was checked",
        ),
        (9, "result: valid"),
        (10, "skipped status W_STATUS_UNKNOWN"),
        (10, "state: entry 184635 was not read"),
        (10, "result: indeterminate"),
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
            "the command {} of the status list example does not print `{claim}`:\n{}",
            index + 1,
            runs[index].stdout
        );
    }
    assert!(
        !runs[9]
            .stdout
            .lines()
            .any(|line| line.starts_with("state: entry")),
        "without --idx no entry is read:\n{}",
        runs[9].stdout
    );
}

#[test]
fn the_status_list_section_says_what_a_list_proves_and_what_it_does_not() {
    let readme = fs::read_to_string(root().join("README.md")).expect("README.md");
    let start = readme.find("\n## Status lists\n").expect("a section");
    let end = readme[start + 1..].find("\n## ").expect("the next section");
    let section = &readme[start..start + 1 + end];
    for needle in [
        "as of the date of the list",
        "never the state now",
        "`W_STATUS_UNKNOWN`",
        "`W_STATUS_STALE`",
        "`W_STATUS_SUSPENDED`",
        "`W_STATUS_CLASSICAL_ONLY`",
        "`E_STATUS_INVALID`",
        "`E_STATUS_TOKEN`",
        "`--accept-suspended`",
        "`--status-max-age`",
        "`--require-status`",
        "`--idx`",
        "checks only the token",
        "`list:` line",
        "a newer list",
        "JWS General",
        "compact",
        "`sub`",
        "ES256 and ML-DSA-65",
        "1 MiB",
        "`status_list_issuers`",
    ] {
        assert!(
            section.contains(needle),
            "the section does not say `{needle}`"
        );
    }
    for claim in [
        "is not revoked now",
        "not revoked now",
        "currently valid",
        "is still valid",
        "valid now",
    ] {
        assert!(!readme.contains(claim), "README.md claims `{claim}`");
    }
}

#[test]
fn the_synopsis_of_the_readme_lists_the_status_command_and_its_flags() {
    let readme = fs::read_to_string(root().join("README.md")).expect("README.md");
    for needle in [
        "glemo-verify status list.jwt --trust bundle.json --trust-pin <sha256>",
        "[--idx <n>]",
        "--status-list list.jwt",
        "[--status-max-age <seconds>]",
        "[--accept-suspended]",
    ] {
        assert!(readme.contains(needle), "README.md does not say `{needle}`");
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
    assert_eq!(vectors, 97);
    for (suite, stated) in [
        ("TV-C", 5),
        ("TV-K", 7),
        ("TV-R", 45),
        ("TV-P", 13),
        ("TV-S", 26),
        ("fixtures", 1),
    ] {
        let counted = fs::read_dir(root().join("vectors").join(suite))
            .expect("a suite")
            .filter(|entry| entry.as_ref().expect("an entry").path().is_dir())
            .count();
        assert_eq!(counted, stated, "{suite}");
    }
    for stated in ["TV-C (5)", "TV-K (7)", "TV-R (45)", "TV-P (13", "TV-S (26"] {
        assert!(readme.contains(stated), "README.md does not say `{stated}`");
    }
    assert!(readme.contains("and one fixture"), "README.md");
    assert!(readme.contains("97 conformance vectors"), "README.md");
    assert!(
        readme.contains("TV-P"),
        "README.md names the presentation vectors"
    );
    let targets = fs::read_dir(root().join("fuzz/fuzz_targets"))
        .expect("the fuzz targets")
        .count();
    assert_eq!(targets, 7);
    assert!(readme.contains("seven `cargo-fuzz` targets"), "README.md");
    for stale in [
        "on the code of this version",
        "14,567,280",
        "30,146",
        "ran for 60 seconds",
        "for 60 seconds each",
        "kb_jwt` ran for one minute",
        "is not repeated for it",
    ] {
        assert!(!readme.contains(stale), "README.md still says `{stale}`");
    }
    let fuzzing = readme
        .lines()
        .find(|line| line.starts_with("- **Fuzzing.**"))
        .expect("the fuzzing paragraph");
    for needle in [
        "`inflate`",
        "signature",
        "status list token parser",
        "`status_list`",
    ] {
        assert!(
            fuzzing.contains(needle),
            "the fuzzing paragraph does not say `{needle}`"
        );
    }
}

/// Whether `line` starts with the attribute of a harness, `#[kani::proof]` or `#[cfg_attr(kani, kani::proof)]`.
fn is_harness(line: &str) -> bool {
    let line = line.trim_start();
    line.starts_with("#[kani::proof") || line.starts_with("#[cfg_attr(kani, kani::proof")
}

/// The attributes of a harness that stand at the start of a line, which is where `cargo kani` reads a harness, in
/// every `.rs` file under `dir`: a line that is a comment does not start with the attribute.
fn harnesses(dir: &std::path::Path) -> usize {
    let mut count = 0;
    for entry in fs::read_dir(dir).expect("a directory") {
        let path = entry.expect("an entry").path();
        if path.is_dir() {
            count += harnesses(&path);
        } else if path.extension().is_some_and(|extension| extension == "rs") {
            count += fs::read_to_string(&path)
                .expect("a source file")
                .lines()
                .filter(|line| is_harness(line))
                .count();
        }
    }
    count
}

#[test]
fn a_harness_is_a_line_that_starts_with_either_attribute_of_kani() {
    for line in [
        "#[kani::proof]",
        "    #[kani::proof]",
        "\t#[kani::proof]",
        "#[cfg_attr(kani, kani::proof)]",
        "    #[cfg_attr(kani, kani::proof)]",
        "#[kani::proof_for_contract(f)]",
    ] {
        assert!(is_harness(line), "`{line}` is a harness");
    }
    for line in [
        "// #[cfg_attr(kani, kani::proof)]",
        "/// #[cfg_attr(kani, kani::proof)]",
        "#[cfg_attr(kani, kani::unwind(3))]",
        "#[cfg(kani)]",
        "#[cfg_attr(miri, kani::proof)]",
        "let attribute = \"#[cfg_attr(kani, kani::proof)]\";",
        "#[test]",
    ] {
        assert!(!is_harness(line), "`{line}` is no harness");
    }
}

#[test]
fn the_kani_count_takes_attribute_lines_of_any_rs_file_and_no_comment() {
    let dir = PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join("kani-count");
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(dir.join("a")).expect("a directory");
    fs::create_dir_all(dir.join("b/c")).expect("a directory");
    let attribute = "#[kani::proof]";
    fs::write(
        dir.join("a/kani.rs"),
        format!("// {attribute} disabled\n    //{attribute}\n/// {attribute}\nfn off() {{}}\n"),
    )
    .expect("write");
    assert_eq!(harnesses(&dir), 0, "a commented attribute is no harness");
    fs::write(
        dir.join("b/c/proofs.rs"),
        format!(
            "fn x() {{}}\n    {attribute}\n    fn proof() {{}}\n\t{attribute}\nfn other() {{}}\n"
        ),
    )
    .expect("write");
    assert_eq!(
        harnesses(&dir),
        2,
        "a harness in a file that is not kani.rs"
    );
    fs::write(dir.join("b/notes.txt"), format!("{attribute}\n")).expect("write");
    fs::write(
        dir.join("a/kani.rs"),
        format!("{attribute}\nfn on() {{}}\n"),
    )
    .expect("write");
    assert_eq!(
        harnesses(&dir),
        3,
        "only .rs files, and a real attribute in kani.rs"
    );
}

#[test]
fn the_readme_counts_the_kani_harnesses_that_the_sources_have() {
    let readme = fs::read_to_string(root().join("README.md")).expect("README.md");
    let proofs = harnesses(&root().join("crates"));
    assert_eq!(proofs, 21);
    assert!(
        readme.contains(&format!("has {proofs} harnesses")),
        "README.md says another number of harnesses than the {proofs} of the sources"
    );
    for stale in ["proves 21 harnesses", "took 9 minutes 45 seconds"] {
        assert!(!readme.contains(stale), "README.md still says `{stale}`");
    }
}

#[test]
fn the_readme_gives_the_figures_of_the_long_fuzz_and_kani_runs_and_says_what_they_cover() {
    let readme = fs::read_to_string(root().join("README.md")).expect("README.md");
    let bullet = |start: &str| -> String {
        readme
            .lines()
            .find(|line| line.starts_with(start))
            .unwrap_or_else(|| panic!("the paragraph {start}"))
            .to_owned()
    };
    let fuzzing = bullet("- **Fuzzing.**");
    let figures = [
        ("disclosures", 889_037_u64),
        ("envelope", 2_195_564),
        ("json_jcs", 2_916_079),
        ("kb_jwt", 5_929_511),
        ("status_list", 324_671),
        ("trust_bundle", 209_560),
        ("verify_receipt", 174_652),
    ];
    let mut targets: Vec<String> = fs::read_dir(root().join("fuzz/fuzz_targets"))
        .expect("the fuzz targets")
        .map(|entry| {
            let name = entry.expect("an entry").file_name();
            name.to_string_lossy().trim_end_matches(".rs").to_owned()
        })
        .collect();
    targets.sort();
    let named: Vec<&str> = figures.iter().map(|(target, _)| *target).collect();
    assert_eq!(targets, named, "a figure for every target");
    for (target, executions, text) in [
        ("disclosures", 889_037_u64, "889,037"),
        ("envelope", 2_195_564, "2,195,564"),
        ("json_jcs", 2_916_079, "2,916,079"),
        ("kb_jwt", 5_929_511, "5,929,511"),
        ("status_list", 324_671, "324,671"),
        ("trust_bundle", 209_560, "209,560"),
        ("verify_receipt", 174_652, "174,652"),
    ] {
        assert_eq!(text.replace(',', "").parse::<u64>(), Ok(executions));
        assert!(figures.contains(&(target, executions)));
        let stated = if target == "disclosures" {
            format!("`{target}` made {text} executions")
        } else {
            format!("`{target}` {text}")
        };
        assert!(
            fuzzing.contains(&stated),
            "the fuzzing paragraph does not say `{stated}`"
        );
    }
    let total: u64 = figures.iter().map(|(_, executions)| executions).sum();
    assert_eq!(total, 12_639_074);
    for needle in [
        "Each of the seven targets ran for ten minutes with `cargo-fuzz` on nightly-2026-11-28 and found no crash",
        "which is 12,639,074 in all",
        "The `status_list` target cannot exercise the Adler-32 comparison, as explained above",
        "which change tests, documentation and the text of messages only",
    ] {
        assert!(
            fuzzing.contains(needle),
            "the fuzzing paragraph does not say `{needle}`"
        );
    }
    let proofs = bullet("- **Bounded proofs.**");
    assert_eq!(harnesses(&root().join("crates/glemo-formats")), 7);
    assert_eq!(harnesses(&root().join("crates/glemo-verify-core")), 14);
    for needle in [
        "A full run of Kani 0.68.0 verified all 21, 7 in `glemo-formats` and 14 in `glemo-verify-core`, with no failure",
        "which change tests, documentation and the text of messages only",
    ] {
        assert!(
            proofs.contains(needle),
            "the paragraph of bounded proofs does not say `{needle}`"
        );
    }
    for stale in [
        "on the code of this version",
        "on this version of the code",
        "no crash on any",
    ] {
        assert!(!readme.contains(stale), "README.md still says `{stale}`");
    }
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

#[test]
fn the_readme_gives_the_last_mutation_run_and_claims_no_more_than_it_covered() {
    let readme = fs::read_to_string(root().join("README.md")).expect("README.md");
    let mutation = readme
        .lines()
        .find(|line| line.starts_with("- **Mutation testing.**"))
        .expect("the mutation paragraph");
    let (formats, cli, emitter) = (708_u64, 195_u64, 194_u64);
    assert_eq!(formats + cli + emitter, 1097);
    assert_eq!(540 + 168, formats);
    assert_eq!(179 + 13 + 2 + 1, cli);
    assert_eq!(162 + 32, emitter);
    for needle in [
        "cargo-mutants 27.1.0",
        "1,097 mutants in all",
        "708 in 10 files of `glemo-formats` and `glemo-verify-core`",
        "(540 caught, 168 unviable, 0 missed, 0 timeouts)",
        "195 in 7 files of the command line crate `glemo-verify`",
        "(179 caught, 13 unviable, 2 timeouts and 1 missed, `receipt.rs`: the notice of `--reexecute` under `--quiet`, one survivor, now caught by a test)",
        "194 in 6 files of the emitter `glemo-vectors` (162 caught, 32 unviable, 0 missed)",
        "both in the name matcher of `vectors run`",
        "The 22 mutants listed as equivalent are left out of the run by the configuration and are not among these figures",
        "did not cover test code, `kani.rs`, `build.rs` or the tables of variants",
        "The weekly run covers `glemo-formats` and `glemo-verify-core` only",
        "which change tests, documentation and the text of messages only",
        "1374 mutants",
        "391 mutants",
    ] {
        assert!(
            mutation.contains(needle),
            "the mutation paragraph does not say `{needle}`"
        );
    }
    for stale in [
        "The command line crate, `glemo-verify`, is not in that run",
        "every mutant of the workspace",
        "no survivor",
    ] {
        assert!(
            !mutation.contains(stale),
            "the paragraph still says `{stale}`"
        );
    }
}
