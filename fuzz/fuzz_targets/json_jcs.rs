#![no_main]

use glemo_formats::{FormatError, jcs, json};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let parsed = json::parse(data);
    let well_formed = json::is_well_formed(data);
    let canonical_parse = jcs::parse_canonical(data);
    let value = match parsed {
        Ok(value) => value,
        Err(error) => {
            if error == FormatError::Json {
                assert!(!well_formed);
            }
            assert_eq!(canonical_parse.err(), Some(error));
            return;
        }
    };
    assert!(well_formed);
    let canonical = jcs::to_vec(&value);
    assert!(json::is_well_formed(&canonical));
    assert_eq!(jcs::parse_canonical(&canonical).as_ref(), Ok(&value));
    assert_eq!(json::parse(&canonical).as_ref(), Ok(&value));
    assert_eq!(jcs::to_vec(&value), canonical);
    if data == canonical.as_slice() {
        assert_eq!(canonical_parse, Ok(value));
    } else {
        assert_eq!(canonical_parse, Err(FormatError::NotCanonical));
    }
});
