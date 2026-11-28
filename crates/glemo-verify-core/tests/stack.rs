//! The stack that loading an ML-DSA-65 key and verifying a signature need, in an optimized build.

#![cfg(not(debug_assertions))]

mod common;

use common::{data_json, hex, to_value};
use glemo_verify_core::sig::{MlDsa65, PublicKey, SignatureBackend};

/// The large values of ML-DSA live on the heap through the `alloc` feature of `ml-dsa`; without it this overflows.
#[test]
fn mldsa65_key_load_and_verify_fit_in_64_kib_of_stack() {
    let example = data_json("rfc9964/ml_dsa_65_jose.json");
    let mut jwk = example["jwk"].clone();
    jwk.as_object_mut().expect("an object").remove("priv");
    let jwk = to_value(&jwk);
    let message = hex(example["raw_to_be_signed"].as_str().expect("text"));
    let signature = hex(example["raw_signature"].as_str().expect("text"));

    let verified = std::thread::Builder::new()
        .stack_size(64 * 1024)
        .spawn(move || {
            let key = PublicKey::from_jwk(&jwk).expect("a valid key");
            MlDsa65.verify(&key, &message, &signature)
        })
        .expect("a thread")
        .join()
        .expect("no stack overflow");
    assert_eq!(verified, Ok(()));
}
