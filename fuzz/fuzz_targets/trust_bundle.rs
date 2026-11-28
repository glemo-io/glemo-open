#![no_main]

use glemo_formats::Code;
use glemo_formats::base64url;
use glemo_formats::trust_bundle::{BundleClaims, BundleEnvelope};
use glemo_fuzz::held_bundle;
use glemo_verify_core::trust::TrustBundle;
use libfuzzer_sys::fuzz_target;
use sha2::{Digest, Sha256};

const CLOCKS: [(u64, bool); 4] = [
    (1_795_700_000, false),
    (1_795_700_000, true),
    (0, false),
    (u64::MAX, true),
];

fuzz_target!(|data: &[u8]| {
    let _ = BundleClaims::parse(data);

    if let Ok(envelope) = BundleEnvelope::parse(data) {
        assert_eq!(
            base64url::decode(envelope.payload_b64()).as_deref(),
            Ok(envelope.payload())
        );
        for index in 0..envelope.signatures().len() {
            assert!(envelope.signing_input(index).is_some());
        }
        let _ = BundleClaims::parse(envelope.payload());

        let pin: [u8; 32] = Sha256::digest(envelope.payload()).into();
        if let Ok(bundle) = TrustBundle::from_anchor(data, &pin) {
            assert_eq!(bundle.payload_hash(), pin);
            for (now, historical) in CLOCKS {
                let _ = bundle.check_clock(now, historical);
            }
        }
        let mut wrong = pin;
        wrong[0] ^= 1;
        let rejected = TrustBundle::from_anchor(data, &wrong).err();
        assert_eq!(rejected.map(|error| error.code), Some(Code::KeyUnknown));
    }

    let held = held_bundle();
    for (now, historical) in CLOCKS {
        let chained = TrustBundle::verify_chain(data, Some(held), now, historical);
        if let Ok(bundle) = chained {
            assert!(bundle.version() > held.version());
            let _ = bundle.warnings();
        }
    }
    assert!(TrustBundle::verify_chain(data, None, CLOCKS[0].0, false).is_err());
});
