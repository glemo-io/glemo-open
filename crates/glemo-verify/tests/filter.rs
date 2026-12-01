//! The `--filter` glob of `vectors run`, compared with a plain recursive matcher over every vector name.

use std::process::Command;

fn run(args: &[&str]) -> (i32, String, String) {
    let output = Command::new(env!("CARGO_BIN_EXE_glemo-verify"))
        .args(args)
        .output()
        .expect("the binary starts");
    (
        output.status.code().expect("an exit code"),
        String::from_utf8(output.stdout).expect("UTF-8"),
        String::from_utf8_lossy(&output.stderr).into_owned(),
    )
}

fn matches(pattern: &[char], name: &[char]) -> bool {
    match pattern.first() {
        None => name.is_empty(),
        Some('*') => {
            matches(&pattern[1..], name) || (!name.is_empty() && matches(pattern, &name[1..]))
        }
        Some('?') => !name.is_empty() && matches(&pattern[1..], &name[1..]),
        Some(c) => name.first() == Some(c) && matches(&pattern[1..], &name[1..]),
    }
}

fn names() -> Vec<String> {
    let (code, stdout, stderr) = run(&["vectors", "run"]);
    assert_eq!(code, 0, "{stderr}");
    stdout
        .lines()
        .filter_map(|line| line.strip_prefix("ok "))
        .map(str::to_owned)
        .collect()
}

#[test]
fn a_filter_selects_exactly_the_names_that_a_plain_glob_matcher_selects() {
    let names = names();
    assert_eq!(names.len(), 97);
    for pattern in [
        "*",
        "**",
        "*-001",
        "TV-*-00?",
        "*R-0?5",
        "TV-C-001*",
        "TV-C-00?*",
        "TV-C-0011",
        "?V-*",
        "*-*-*",
        "TV-R-04*",
        "*7",
        "TV-K-007*",
        "fixtures*",
        "*mandate",
        "*TV-P-0*3",
        "TV-?-0*1",
        "t*",
        "TV-P-00",
        "*-00*-*",
        "TV-C-001??",
        "T*V*-*0*5",
        "TV-S-*",
        "TV-S-00?",
        "*S-010",
        "TV-S-0?7",
        "TV-S-02?",
        "*S-023",
        "*S-026",
        "TV-S-01?",
        "*-S-*9",
        "TV-?-00[",
    ] {
        let wanted: Vec<&String> = names
            .iter()
            .filter(|name| {
                matches(
                    &pattern.chars().collect::<Vec<_>>(),
                    &name.chars().collect::<Vec<_>>(),
                )
            })
            .collect();
        let (code, stdout, _) = run(&["vectors", "run", "--filter", pattern]);
        if wanted.is_empty() {
            assert_eq!(code, 64, "{pattern}");
            assert!(stdout.is_empty(), "{pattern}");
            continue;
        }
        assert_eq!(code, 0, "{pattern}");
        let got: Vec<&str> = stdout
            .lines()
            .filter_map(|line| line.strip_prefix("ok "))
            .collect();
        assert_eq!(got, wanted, "{pattern}");
        assert!(
            stdout.ends_with(&format!("{} passed, 0 failed\n", wanted.len())),
            "{pattern}: {stdout}"
        );
    }
}

fn copy_tree(from: &std::path::Path, to: &std::path::Path) {
    std::fs::create_dir_all(to).expect("a directory");
    for entry in std::fs::read_dir(from).expect("a directory to copy") {
        let entry = entry.expect("an entry");
        let target = to.join(entry.file_name());
        if entry.path().is_dir() {
            copy_tree(&entry.path(), &target);
        } else {
            std::fs::copy(entry.path(), target).expect("a copy");
        }
    }
}

#[test]
fn a_frozen_file_that_differs_names_the_first_byte_that_differs() {
    let corpus = std::path::PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join("first-difference");
    let _ = std::fs::remove_dir_all(&corpus);
    copy_tree(
        &std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../vectors"),
        &corpus,
    );
    let cases = [
        ("TV-C/C-001/expected/canonical.json", "TV-C-001", 3_usize),
        ("TV-P/P-001/expected/report.json", "TV-P-001", 10),
        ("TV-S/S-001/expected/report.json", "TV-S-001", 10),
    ];
    for (file, name, at) in cases {
        let path = corpus.join(file);
        let original = std::fs::read(&path).expect("a frozen file");
        for (position, changed) in [(at, true), (original.len() - 1, false)] {
            let mut bytes = original.clone();
            if changed {
                bytes[position] ^= 1;
            } else {
                bytes.pop();
            }
            std::fs::write(&path, bytes).expect("write");
            let (code, stdout, stderr) = run(&[
                "vectors",
                "run",
                "--corpus",
                corpus.to_str().expect("a path"),
                "--filter",
                name,
            ]);
            assert_eq!(code, 1, "{file}: {stdout}{stderr}");
            assert!(
                stdout.contains(&format!("at byte {position}")),
                "{file} at {position}: {stdout}{stderr}"
            );
        }
        std::fs::write(&path, original).expect("restore");
    }
}
