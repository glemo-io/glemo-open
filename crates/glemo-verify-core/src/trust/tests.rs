//! The lookup of the key of a status list token when the claims of a bundle are not ones the reader accepts.

use super::TrustBundle;
use alloc::collections::BTreeMap;
use alloc::string::ToString;
use alloc::vec::Vec;
use glemo_formats::trust_bundle::{BundleClaims, BundleEnvelope};

const VECTOR_BUNDLE: &[u8] = include_bytes!("../../../../vectors/TV-R/R-001/input/trust.json");
const URI: &str = "https://status.glemo.io/receipts/2026-11/07";

fn bundle(claims: BundleClaims) -> TrustBundle {
    TrustBundle {
        claims,
        keys: BTreeMap::new(),
        payload_hash: [0; 32],
        warnings: Vec::new(),
    }
}

fn claims() -> BundleClaims {
    let envelope = BundleEnvelope::parse(VECTOR_BUNDLE).expect("the bundle of vector R-001");
    BundleClaims::parse(envelope.payload()).expect("its claims")
}

#[test]
fn no_key_is_found_when_two_entries_cover_the_list_though_the_reader_never_accepts_that() {
    let one = claims();
    let first = one.status_list_issuers[0].keys[0].kid.clone();
    let found = bundle(one.clone());
    assert!(found.status_key(URI, &first).is_some());
    assert!(found.status_key(URI, "unknown").is_none());

    let mut second = one.status_list_issuers[0].clone();
    second.iss = "https://status-b.glemo.io".to_string();
    second.keys[0].kid = "A".repeat(43);
    let mut two = one;
    two.status_list_issuers.push(second);
    let both = bundle(two);
    for kid in [first.as_str(), "A".repeat(43).as_str()] {
        assert!(both.status_key(URI, kid).is_none(), "{kid}");
    }
}
