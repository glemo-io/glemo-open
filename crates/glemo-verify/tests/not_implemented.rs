//! Until verification is implemented the binary must never report success for a receipt.

use std::process::Command;

fn run(args: &[&str]) -> std::process::Output {
    Command::new(env!("CARGO_BIN_EXE_glemo-verify"))
        .args(args)
        .output()
        .expect("the binary starts")
}

#[test]
fn a_receipt_argument_exits_with_usage_error() {
    let output = run(&["receipt.jws"]);
    assert_eq!(output.status.code(), Some(64));
    assert!(String::from_utf8_lossy(&output.stderr).contains("not implemented"));
    assert!(output.stdout.is_empty());
}

#[test]
fn no_arguments_exit_with_usage_error() {
    let output = run(&[]);
    assert_eq!(output.status.code(), Some(64));
}

#[test]
fn version_flag_prints_the_version() {
    let output = run(&["--version"]);
    assert_eq!(output.status.code(), Some(0));
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert_eq!(
        stdout.trim_end(),
        format!("glemo-verify {}", env!("CARGO_PKG_VERSION"))
    );
}

#[test]
fn help_flag_exits_zero() {
    let output = run(&["--help"]);
    assert_eq!(output.status.code(), Some(0));
    assert!(String::from_utf8_lossy(&output.stdout).contains("Usage"));
}
