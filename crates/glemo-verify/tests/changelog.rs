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
        "step 9 verifies the Key Binding JWT",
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
        "transparency log",
        "attestations",
        "EdDSA holders",
    ] {
        assert!(sentence.contains(feature), "the sentence omits {feature}");
    }
    assert!(
        !sentence.contains("status lists"),
        "status lists are built and leave the sentence: {sentence}"
    );
    for feature in [
        "E_DISCLOSURE_EXCESS",
        "options.presentation",
        "named presentations",
        "mandates",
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
fn the_changelog_claims_no_fuzz_run_that_predates_the_code_it_describes() {
    let changelog = unreleased();
    assert!(
        changelog.contains("seven `cargo-fuzz` targets")
            || changelog.contains("a seventh `cargo-fuzz` target"),
        "the CHANGELOG counts the fuzz targets"
    );
    for stale in [
        "Each target but `kb_jwt` ran for 10 minutes without a crash, on the code before step 9",
        "for 60 seconds",
        "on the code of this version",
        "14,567,280",
        "30,146",
        "ran for one minute without a crash",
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
        "`StatusListToken::parse`",
        "`StatusListToken::inflate`",
        "`StatusList`",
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

#[test]
fn the_changelog_says_that_a_compact_token_with_a_sig_policy_is_refused_and_that_the_list_is_inflated_last()
 {
    let changelog = unreleased();
    for needle in [
        "a compact token whose payload carries `sig_policy` is refused with `E_STATUS_TOKEN`",
        "ES256 half of a General token",
        "`inflate` runs only after every signature has verified",
        "the two forms",
        "JWS General",
    ] {
        assert!(
            changelog.contains(needle),
            "the CHANGELOG does not say `{needle}`"
        );
    }
}

#[test]
fn the_changelog_lists_step_10_its_checks_and_its_codes() {
    let changelog = unreleased();
    for needle in [
        "step 10 verifies the status list token",
        "so the verifier runs steps 1 to 10, 15 and 16 of section 3.2",
        "`status_token`",
        "`status_freshness`",
        "`status`",
        "`E_STATUS_TOKEN`",
        "`E_STATUS_INVALID`",
        "`E_STATUS_SUSPENDED`",
        "`E_STATUS_CONSUMED`",
        "`W_STATUS_STALE`",
        "`W_STATUS_UNKNOWN`",
        "`W_STATUS_SUSPENDED`",
        "`W_STATUS_CLASSICAL_ONLY`",
        "`status.as_of`",
        "as of the `iat` of the list",
        "never the state now",
        "`accept_suspended`",
        "`status_max_age`",
        "`require_status`",
        "`verify_status_list_token`",
        "`indeterminate` when an index was asked for",
    ] {
        assert!(
            changelog.contains(needle),
            "the CHANGELOG does not say `{needle}`"
        );
    }
}

#[test]
fn the_changelog_replaces_the_lookup_of_a_status_key_by_issuer_and_lists_the_rules_of_uri_prefix() {
    let changelog = unreleased();
    for needle in [
        "`status_key(uri, kid)`",
        "`status_list_key(iss, kid)`",
        "`status_list_issuers[].uri_prefix`",
        "one canonical spelling",
        "ends in a slash",
        "no query, no fragment and no percent sign",
        "no empty, `.` or `..` path segment",
        "a port only if it is not 443 and does not start with a zero",
        "a host that is a DNS name",
        "a prefix of, or equal to, another",
        "one entry covers a list",
        "both signatures",
        "the entry of a log key may be repeated exactly, once, as a status list issuer key",
        "a header carries a crit member the profile does not accept",
        "`E_CRIT_UNSUPPORTED`",
    ] {
        assert!(
            changelog.contains(needle),
            "the CHANGELOG does not say `{needle}`"
        );
    }
    let removed = changelog
        .find("### Removed")
        .expect("a Removed section for the lookup");
    assert!(
        changelog[removed..].contains("`status_list_key(iss, kid)`"),
        "the removal is listed under Removed"
    );
    let lookups = changelog
        .lines()
        .find(|line| line.contains("Lookups resolve keys:"))
        .expect("the list of lookups");
    assert!(lookups.contains("`status_key`"), "{lookups}");
    assert!(!lookups.contains("`status_list_key`"), "{lookups}");
}

#[test]
fn the_changelog_lists_the_status_vectors_and_the_command_line() {
    let changelog = unreleased();
    for needle in [
        "S-001 to S-026",
        "`vectors/TV-S`",
        "The corpus has 97 vectors",
        "`glemo-verify status`",
        "`--idx`",
        "`--accept-suspended`",
        "`--status-max-age`",
        "`--status-list`",
        "checks only the token",
        "`--warnings-as-errors`",
        "exit 64",
        "`state:` line",
    ] {
        assert!(
            changelog.contains(needle),
            "the CHANGELOG does not say `{needle}`"
        );
    }
    for stale in [
        "The corpus has 71 vectors",
        "Steps 10 to 14",
        "(`--status-list`, `--checkpoint`",
        "the status of a receipt is not checked by this version",
        "no step of the verifier reads it yet",
        "`status_list_key`, `release_key`",
    ] {
        assert!(
            !changelog.contains(stale),
            "the CHANGELOG still says `{stale}`"
        );
    }
}

#[test]
fn contributing_says_how_to_mutate_the_command_line_and_names_seven_fuzz_targets() {
    let contributing = read("CONTRIBUTING.md");
    for needle in [
        "seven fuzz targets",
        "--in-diff",
        "--test-package glemo-verify",
        "`glemo-verify`",
    ] {
        assert!(
            contributing.contains(needle),
            "CONTRIBUTING.md does not say `{needle}`"
        );
    }
    assert!(!contributing.contains("six fuzz targets"));
}

#[test]
fn the_changelog_says_what_the_standalone_report_names_and_that_the_receipt_flags_need_a_list() {
    let changelog = unreleased();
    for needle in [
        "carries the `status` object whenever its token is authentic",
        "`uri` is the `sub` of the token",
        "`idx` is the index that was asked for, or null",
        "`as_of` is the `iat` of the list only when a state was read",
        "a `list:` line",
        "no entry was read",
        "`--accept-suspended` and `--status-max-age` of `receipt` need `--status-list`",
        "refuses a vector that holds both `input/status-list.json` and `input/status-list.jwt`",
        "S-011 to S-026",
    ] {
        assert!(
            changelog.contains(needle),
            "the CHANGELOG does not say `{needle}`"
        );
    }
    for needle in [
        "It reports the check `trust_bundle` and, once the bundle is accepted, `status_token`; `status_freshness` only when the list is stale or expired, and `status` only when an index is given",
        "S-024 to S-026 each add one",
        "two public key seeds",
        "a second status list issuer",
        "`vectors/keys/seeds.json`",
        "S-024 is signed by the keys of a second status list issuer that the bundle lists under another prefix",
        "so the signatures verify but the `kid` is not a key of the issuer that covers the list",
        "S-025 is signed by a status key that was not valid at the `iat` of the list",
        "S-026 carries an ES256 signature by `status/es256` whose `kid` names the key `status/ml-dsa-65`",
        "an ML-DSA-65 signature of its own token by that key",
    ] {
        assert!(
            changelog.contains(needle),
            "the CHANGELOG does not say `{needle}`"
        );
    }
    for stale in [
        "reports the `sub` of the list and does not compare",
        "and `status` only when a state was read",
        "the three that sign with a key the bundle lists but that a status list must not take",
        "`status_token` and `status_freshness` when the list is stale or expired",
    ] {
        assert!(
            !changelog.contains(stale),
            "the CHANGELOG still says `{stale}`"
        );
    }
}

#[test]
fn the_changelog_says_which_results_a_manifest_entry_has_and_that_the_runner_refuses_others() {
    let changelog = unreleased();
    for needle in [
        "compares the result of each report with the `result` of its entry in `MANIFEST.json`",
        "`valid`, `invalid`, `indeterminate` or `trust_error`",
        "refuses a manifest with an entry whose `result` is missing or is none of these (exit 3)",
    ] {
        assert!(
            changelog.contains(needle),
            "the CHANGELOG does not say `{needle}`"
        );
    }
}

fn public_names_of_status_list() -> Vec<String> {
    let root = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../..");
    let source = fs::read_to_string(root.join("crates/glemo-formats/src/status_list.rs"))
        .expect("the status list module");
    let mut names = Vec::new();
    for line in source.lines() {
        let item = line.strip_prefix("    ").unwrap_or(line);
        let Some(rest) = item.strip_prefix("pub ") else {
            continue;
        };
        let rest = rest.strip_prefix("const ").map_or(rest, |after| {
            if after.starts_with("fn ") {
                after
            } else {
                rest
            }
        });
        let Some((kind, after)) = rest.split_once(' ') else {
            continue;
        };
        if matches!(kind, "const" | "fn" | "struct" | "enum") {
            let end = after
                .find(|c: char| !(c.is_alphanumeric() || c == '_'))
                .unwrap_or(after.len());
            names.push(after[..end].to_owned());
        }
    }
    names
}

#[test]
fn the_changelog_names_every_public_item_of_the_status_list_module() {
    let names = public_names_of_status_list();
    for expected in [
        "TYP",
        "MAX_TOKEN_BYTES",
        "MAX_LIST_BYTES",
        "MAX_LIFETIME",
        "StatusTokenReason",
        "TokenForm",
        "StatusSignature",
        "StatusListToken",
        "StatusList",
        "read_entry",
        "parse",
        "inflate",
        "signing_input",
    ] {
        assert!(
            names.iter().any(|name| name == expected),
            "the scan of the source misses {expected}: {names:?}"
        );
    }
    let changelog = unreleased();
    for name in &names {
        assert!(
            changelog.contains(&format!("`{name}`"))
                || changelog.contains(&format!("::{name}`"))
                || changelog.contains(&format!("`{name}("))
                || changelog.contains(&format!("::{name}(")),
            "the CHANGELOG does not name `{name}` of glemo_formats::status_list"
        );
    }
}

#[test]
fn the_changelog_gives_the_last_mutation_run_without_claiming_more_than_it_covered() {
    let changelog = unreleased();
    for needle in [
        "1,097 mutants in all",
        "708 in `glemo-formats` and `glemo-verify-core` (540 caught, 168 unviable, 0 missed, 0 timeouts)",
        "195 in `glemo-verify` (179 caught, 13 unviable, 2 timeouts, 1 missed and now caught by a test)",
        "194 in `glemo-vectors` (162 caught, 32 unviable, 0 missed)",
        "not test code, `kani.rs`, `build.rs` or the tables of variants",
    ] {
        assert!(
            changelog.contains(needle),
            "the CHANGELOG does not say `{needle}`"
        );
    }
    assert!(!changelog.contains("no survivor"));
}
