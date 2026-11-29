#![no_main]

use glemo_formats::kb_jwt::{KbJwt, KbJwtReason, MAX_KB_JWT_BYTES};
use glemo_formats::json::{self, Value};
use glemo_formats::{Code, FormatError, base64url};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    if let Ok(text) = std::str::from_utf8(data) {
        check(text);
    }
    let mut parts = data.splitn(3, |byte| *byte == 0);
    if let (Some(header), Some(payload), Some(signature)) =
        (parts.next(), parts.next(), parts.next())
    {
        check(&format!(
            "{}.{}.{}",
            base64url::encode(header),
            base64url::encode(payload),
            base64url::encode(signature)
        ));
    }
});

fn check(text: &str) {
    let parsed = KbJwt::parse(text);
    assert_eq!(parsed, KbJwt::parse(text));
    let token = match parsed {
        Ok(token) => token,
        Err(error) => {
            assert!(matches!(error, FormatError::KbJwt(_)));
            assert_eq!(error.code(), Code::KbJwt);
            if text.len() > MAX_KB_JWT_BYTES {
                assert_eq!(error, FormatError::KbJwt(KbJwtReason::TooLarge));
            }
            assert!(!error.to_string().is_empty());
            return;
        }
    };
    assert!(text.len() <= MAX_KB_JWT_BYTES);
    let parts: Vec<&str> = text.split('.').collect();
    assert_eq!(parts.len(), 3);
    assert!(parts.iter().all(|part| !part.is_empty()));
    assert_eq!(
        token.signing_input(),
        format!("{}.{}", parts[0], parts[1]).as_bytes()
    );
    assert_eq!(token.signature().len(), 64);
    assert_eq!(
        base64url::decode(parts[2]).as_deref(),
        Ok(token.signature())
    );

    let header = object(parts[0]);
    assert_eq!(header.get("typ"), Some(&Value::String("kb+jwt".to_owned())));
    assert_eq!(header.get("alg"), Some(&Value::String("ES256".to_owned())));
    for name in ["crit", "b64", "x5c", "x5u", "jku"] {
        assert!(!header.contains_key(name));
    }
    match (header.get("jwk"), token.header_jwk()) {
        (None, None) => {}
        (Some(Value::Object(expected)), Some(found)) => assert_eq!(expected, found),
        other => panic!("{other:?}"),
    }

    let payload = object(parts[1]);
    assert_eq!(time(payload.get("iat")), Some(token.iat));
    assert_eq!(string(payload.get("aud")), Some(token.aud.as_str()));
    assert_eq!(string(payload.get("nonce")), Some(token.nonce.as_str()));
    assert_eq!(
        string(payload.get("sd_hash")),
        Some(base64url::encode(&token.sd_hash).as_str())
    );
    assert_eq!(payload.get("exp").map(|exp| time(Some(exp))), token.exp.map(Some));
    assert_eq!(payload.get("nbf").map(|nbf| time(Some(nbf))), token.nbf.map(Some));
}

fn object(part: &str) -> std::collections::BTreeMap<String, Value> {
    let bytes = base64url::decode(part).expect("the part decoded");
    match json::parse(&bytes) {
        Ok(Value::Object(members)) => members,
        other => panic!("{other:?}"),
    }
}

fn string(value: Option<&Value>) -> Option<&str> {
    match value {
        Some(Value::String(text)) => Some(text),
        _ => None,
    }
}

fn time(value: Option<&Value>) -> Option<u64> {
    match value {
        Some(Value::Int(number)) => u64::try_from(number.get()).ok(),
        _ => None,
    }
}
