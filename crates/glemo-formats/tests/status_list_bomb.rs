//! A status list token that inflates to far more than the limit from a few kilobytes is refused without the process
//! growing far beyond the limit: the peak resident set of a child process that parses it is read from `/proc`, so the
//! bytes of the bomb that the test builds are not in it.

#![cfg(target_os = "linux")]

use glemo_formats::FormatError;
use glemo_formats::base64url;
use glemo_formats::status_list::{StatusListToken, StatusTokenReason};
use miniz_oxide::deflate::compress_to_vec_zlib;
use std::io::{Read, Write};
use std::process::{Command, Stdio};

const CHILD: &str = "STATUS_LIST_BOMB_CHILD";
const BOMB_BYTES: usize = 64 * 1024 * 1024;
const GROWTH_LIMIT_KB: u64 = 6 * 1024;

fn peak_kb() -> u64 {
    let status = std::fs::read_to_string("/proc/self/status").expect("/proc/self/status");
    let line = status
        .lines()
        .find(|line| line.starts_with("VmHWM:"))
        .expect("a VmHWM line");
    line.split_whitespace()
        .nth(1)
        .expect("a number")
        .parse()
        .expect("kilobytes")
}

fn token(list: &[u8]) -> Vec<u8> {
    let compressed = compress_to_vec_zlib(list, 9);
    let header = base64url::encode(
        format!(
            "{{\"alg\":\"ES256\",\"kid\":\"{}\",\"typ\":\"statuslist+jwt\"}}",
            base64url::encode(&[1; 32])
        )
        .as_bytes(),
    );
    let payload = base64url::encode(
        format!(
            "{{\"exp\":1793620800,\"iat\":1793534400,\"status_list\":{{\"bits\":2,\"lst\":\"{}\"}},\"sub\":\"https://status.example.test/l\"}}",
            base64url::encode(&compressed)
        )
        .as_bytes(),
    );
    format!("{header}.{payload}.{}", base64url::encode(&[7; 64])).into_bytes()
}

#[test]
fn child_parses_a_token_from_stdin() {
    if std::env::var_os(CHILD).is_none() {
        return;
    }
    let mut bytes = Vec::new();
    std::io::stdin()
        .read_to_end(&mut bytes)
        .expect("a token on stdin");
    let before = peak_kb();
    let token = StatusListToken::parse(&bytes).expect("a token that parses without inflating");
    let parsed = peak_kb();
    assert!(
        parsed.saturating_sub(before) <= GROWTH_LIMIT_KB,
        "parse grew the peak by {} KiB",
        parsed.saturating_sub(before)
    );
    let result = token.inflate();
    let after = peak_kb();
    assert_eq!(
        result,
        Err(FormatError::StatusToken(StatusTokenReason::ListTooLarge))
    );
    println!("PEAK_GROWTH_KB={}", after.saturating_sub(before));
}

#[test]
fn a_bomb_is_refused_without_growing_the_process_beyond_the_limit() {
    let bomb = token(&vec![0_u8; BOMB_BYTES]);
    assert!(bomb.len() < 200_000, "{}", bomb.len());
    let mut child = Command::new(std::env::current_exe().expect("this test binary"))
        .args(["--exact", "child_parses_a_token_from_stdin", "--nocapture"])
        .env(CHILD, "1")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("a child process");
    child
        .stdin
        .take()
        .expect("stdin")
        .write_all(&bomb)
        .expect("the token is written");
    let output = child.wait_with_output().expect("the child ends");
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(
        output.status.success(),
        "{stdout}{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let growth: u64 = stdout
        .lines()
        .find_map(|line| line.strip_prefix("PEAK_GROWTH_KB="))
        .expect("the growth of the peak")
        .parse()
        .expect("kilobytes");
    assert!(
        growth <= GROWTH_LIMIT_KB,
        "the peak grew by {growth} KiB while parsing a bomb of {} MiB",
        BOMB_BYTES >> 20
    );
}
