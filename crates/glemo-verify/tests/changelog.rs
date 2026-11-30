//! What the CHANGELOG and CONTRIBUTING say about step 9 and about the upgrade of the seed script.

use std::fs;
use std::path::PathBuf;

fn read(name: &str) -> String {
    let root = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../..");
    fs::read_to_string(root.join(name)).unwrap_or_else(|_| panic!("{name} is readable"))
}

fn unreleased() -> String {
    let changelog = read("CHANGELOG.md");
    let start = changelog
        .find("## [Unreleased]")
        .expect("an Unreleased section");
    changelog[start..].to_owned()
}

#[test]
fn the_changelog_and_contributing_tell_a_contributor_to_delete_a_seed_directory_of_the_earlier_script()
 {
    for file in ["CHANGELOG.md", "CONTRIBUTING.md"] {
        let text = read(file);
        for needle in ["fuzz/seeds", ".fuzz-seed", "delete"] {
            assert!(text.contains(needle), "{file} does not say `{needle}`");
        }
    }
}

#[test]
fn the_changelog_lists_what_step_9_verifies_and_what_it_refuses() {
    let changelog = unreleased();
    for needle in [
        "steps 1 to 9",
        "cnf.jkt",
        "cnf.jwk",
        "high-S",
        "a fractional `iat` is `E_KB_JWT`",
        "E_KB_JWT",
        "E_KB_REQUIRED",
        "E_PARSE",
        "signatures[0].header.kb_jwt",
        "expected_aud",
        "expected_nonce",
        "TV-P",
        "flattened",
    ] {
        assert!(
            changelog.contains(needle),
            "the CHANGELOG does not say `{needle}`"
        );
    }
}

#[test]
fn the_changelog_gives_the_skew_of_iat_exp_and_nbf() {
    let changelog = unreleased();
    for needle in [
        "`iat` is within `max_skew` seconds of the clock in either direction",
        "`exp` may be at most `max_skew` seconds in the past and `nbf` at most `max_skew` seconds ahead",
    ] {
        assert!(
            changelog.contains(needle),
            "the CHANGELOG does not say `{needle}`"
        );
    }
    assert!(
        !changelog.contains("`exp` has not passed and `nbf` is not ahead"),
        "the CHANGELOG still gives exp and nbf without the skew"
    );
}

#[test]
fn the_changelog_does_not_say_that_the_key_binding_is_unsupported_or_not_called() {
    let changelog = unreleased();
    for stale in [
        "the verifier does not call it yet",
        "`--kb-jwt` with `--aud` and `--nonce`) are passed to the core",
        "Steps 9 to 14 are not part of this version",
        "five `cargo-fuzz` targets",
    ] {
        assert!(
            !changelog.contains(stale),
            "the CHANGELOG still says `{stale}`"
        );
    }
}

#[test]
fn the_changelog_names_what_is_not_built_only_inside_its_not_built_sentence() {
    let changelog = unreleased();
    let marker = "Not built in this version:";
    let (claims, sentence) = changelog
        .split_once(marker)
        .expect("a sentence that says what is not built in this version");
    let sentence = sentence.lines().next().expect("a line");
    for feature in [
        "E_DISCLOSURE_EXCESS",
        "options.presentation",
        "named presentations",
        "mandates",
        "status lists",
        "transparency log",
        "attestations",
        "EdDSA holders",
    ] {
        assert!(sentence.contains(feature), "the sentence omits {feature}");
    }
    for feature in [
        "E_DISCLOSURE_EXCESS",
        "options.presentation",
        "named presentations",
        "mandates",
        "status lists",
        "transparency log",
        "attestations",
        "EdDSA holders",
    ] {
        assert!(
            !claims.contains(feature) && changelog.matches(feature).count() == 1,
            "{feature} appears outside the not-built sentence"
        );
    }
}

#[test]
fn the_changelog_says_what_the_fuzz_run_of_this_code_did() {
    let changelog = unreleased();
    assert!(
        changelog.contains(
            "all six ran for 10 minutes each on the code of this version, from those seeds, without a crash: 14,567,280 executions in all"
        ),
        "the CHANGELOG does not give the fuzz run of this version"
    );
    for stale in [
        "Each target but `kb_jwt` ran for 10 minutes without a crash, on the code before step 9",
        "for 60 seconds",
    ] {
        assert!(
            !changelog.contains(stale),
            "the CHANGELOG still says `{stale}`"
        );
    }
}

fn steps_after(text: &str, before: &str, after: &str, last: bool) -> String {
    let at = if last {
        text.rfind(before)
    } else {
        text.find(before)
    }
    .unwrap_or_else(|| panic!("`{before}` is not there"));
    let rest = &text[at + before.len()..];
    let end = rest
        .find(after)
        .unwrap_or_else(|| panic!("`{after}` does not follow `{before}`"));
    rest[..end].to_owned()
}

#[test]
fn the_changelog_and_the_readme_list_the_same_steps() {
    let readme = steps_after(
        &read("README.md"),
        "implements verification steps ",
        " of the receipt profile",
        false,
    );
    let changelog = steps_after(
        &unreleased(),
        "so the verifier runs steps ",
        " of section 3.2",
        true,
    );
    assert!(readme.starts_with("1 to "), "README steps: `{readme}`");
    assert_eq!(
        changelog, readme,
        "the CHANGELOG lists steps `{changelog}` and the README `{readme}`"
    );
}

#[test]
fn the_changelog_lists_the_status_list_token_its_dependency_and_its_proofs() {
    let changelog = unreleased();
    for needle in [
        "`status_list::StatusListToken`",
        "`E_STATUS_TOKEN`",
        "`W_STATUS_SUSPENDED`",
        "`miniz_oxide` 0.9.1",
        "1 MiB",
        "a seventh `cargo-fuzz` target, `status_list`",
        "a Kani harness",
    ] {
        assert!(
            changelog.contains(needle),
            "the CHANGELOG does not say `{needle}`"
        );
    }
    assert!(
        !changelog.contains("`base64ct` is the only production dependency"),
        "the CHANGELOG still says that base64ct is the only production dependency"
    );
}
