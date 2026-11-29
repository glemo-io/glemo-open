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
        "integer",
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
fn the_changelog_does_not_claim_what_this_version_does_not_build() {
    let changelog = unreleased();
    let built = changelog.lines().filter(|line| line.starts_with("- "));
    for line in built {
        for feature in ["options.presentation", "E_DISCLOSURE_EXCESS"] {
            assert!(
                !line.contains(feature) || line.contains("not "),
                "a line claims {feature} without saying that it is not built: {line}"
            );
        }
    }
}
