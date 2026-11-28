//! The stack that verifying the chain of a full trust bundle needs, in an optimized build.

#![cfg(not(debug_assertions))]

mod common;

use common::bundle::{CURRENT_VERSION, NOW, Roots, current, payload, payload_hash, signed};
use glemo_verify_core::trust::TrustBundle;

/// Parsing, loading every key of the bundle and verifying both root signatures must not depend on the caller's stack.
#[test]
fn verifying_a_bundle_chain_fits_in_96_kib_of_stack() {
    let (held_payload, held_bytes) = current();
    let pin = payload_hash(&held_payload);
    let roots = Roots::new("a");
    let candidate = signed(
        &payload(CURRENT_VERSION + 1, common::bundle::CANDIDATE_IAT, &roots),
        &roots,
    );

    let version = std::thread::Builder::new()
        .stack_size(96 * 1024)
        .spawn(move || {
            let held = TrustBundle::from_anchor(&held_bytes, &pin).expect("the pinned bundle");
            TrustBundle::verify_chain(&candidate, Some(&held), NOW, false)
                .expect("a valid chain")
                .version()
        })
        .expect("a thread")
        .join()
        .expect("no stack overflow");
    assert_eq!(version, CURRENT_VERSION + 1);
}
