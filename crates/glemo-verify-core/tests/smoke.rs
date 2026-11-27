//! Smoke test for the verification core crate.

#[test]
fn version_matches_the_package() {
    assert_eq!(glemo_verify_core::VERSION, env!("CARGO_PKG_VERSION"));
}
