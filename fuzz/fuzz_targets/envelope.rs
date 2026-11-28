#![no_main]

use glemo_formats::base64url;
use glemo_formats::envelope::{Envelope, MAX_ENVELOPE_BYTES};
use glemo_formats::{FormatError, json};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let parsed = Envelope::parse(data);
    let Ok(envelope) = parsed.clone() else {
        let error = parsed.expect_err("the parse failed");
        if data.len() > MAX_ENVELOPE_BYTES {
            assert_eq!(error, FormatError::Size);
        }
        let _ = error.code();
        return;
    };
    assert!(data.len() <= MAX_ENVELOPE_BYTES);
    assert!(json::is_well_formed(data));
    assert_eq!(
        base64url::decode(envelope.payload_b64()).as_deref(),
        Ok(envelope.payload())
    );
    let signatures = envelope.signatures();
    assert!(!signatures.is_empty());
    for (index, signature) in signatures.iter().enumerate() {
        let mut expected = signature.protected_b64().as_bytes().to_vec();
        expected.push(b'.');
        expected.extend_from_slice(envelope.payload_b64().as_bytes());
        assert_eq!(envelope.signing_input(index), Some(expected));
        assert!(base64url::decode(signature.protected_b64()).is_ok());
        let _ = signature.header();
        let _ = signature.signature();
    }
    assert_eq!(envelope.signing_input(signatures.len()), None);
    let unprotected = envelope.unprotected();
    let _ = (
        unprotected.disclosures(),
        unprotected.kb_jwt(),
        unprotected.receipts(),
    );
    assert_eq!(parsed, Ok(envelope));
});
