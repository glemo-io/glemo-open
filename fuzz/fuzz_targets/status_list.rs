#![no_main]

use glemo_formats::header::Alg;
use glemo_formats::status_list::{
    MAX_LIFETIME, MAX_LIST_BYTES, MAX_TOKEN_BYTES, StatusList, StatusListToken, StatusTokenReason,
    TokenForm, read_entry,
};
use glemo_formats::{Code, FormatError, base64url};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    check(data);
    let list = &data[..data.len().min(65_535)];
    if !list.is_empty() {
        built(list);
    }
});

fn check(data: &[u8]) {
    let parsed = StatusListToken::parse(data);
    assert_eq!(parsed, StatusListToken::parse(data));
    let token = match parsed {
        Ok(token) => token,
        Err(error) => {
            assert!(matches!(error, FormatError::StatusToken(_)));
            assert_eq!(error.code(), Code::StatusToken);
            if data.len() > MAX_TOKEN_BYTES {
                assert_eq!(error, FormatError::StatusToken(StatusTokenReason::TooLarge));
            }
            assert!(!error.to_string().is_empty());
            return;
        }
    };
    assert!(data.len() <= MAX_TOKEN_BYTES);
    let signatures = token.signatures();
    match token.form() {
        TokenForm::Compact => {
            assert_eq!(signatures.len(), 1);
            assert_eq!(signatures[0].alg(), Alg::Es256);
            assert_eq!(signatures[0].signature().len(), 64);
        }
        TokenForm::General => {
            assert_eq!(signatures.len(), 2);
            assert_eq!(signatures[0].alg(), Alg::Es256);
            assert_eq!(signatures[0].signature().len(), 64);
            assert_eq!(signatures[1].alg(), Alg::MlDsa65);
            assert_eq!(signatures[1].signature().len(), 3309);
        }
        _ => panic!("a form the target does not know"),
    }
    for signature in signatures {
        assert_eq!(base64url::decode(signature.kid()).map(|kid| kid.len()), Ok(32));
        assert_eq!(
            signature.signing_input().iter().filter(|byte| **byte == b'.').count(),
            1
        );
    }
    assert!(!token.sub().is_empty());
    assert!(token.exp() > token.iat());
    assert!(token.exp() - token.iat() <= MAX_LIFETIME);
    assert!(token.ttl().is_none_or(|ttl| ttl > 0));
    match token.inflate() {
        Ok(list) => {
            assert_eq!(token.inflate(), Ok(list.clone()));
            entries(&list);
        }
        Err(error) => {
            assert!(matches!(error, FormatError::StatusToken(_)));
            assert_eq!(error.code(), Code::StatusToken);
            assert!(!error.to_string().is_empty());
        }
    }
}

fn entries(inflated: &StatusList) {
    let list = inflated.bytes();
    assert!(!list.is_empty() && list.len() <= MAX_LIST_BYTES);
    let count = inflated.entries();
    assert_eq!(count, 4 * list.len() as u64);
    for idx in [0, 1, count - 1, count, count + 1, 1 << 53, u64::MAX / 4, u64::MAX / 2, u64::MAX] {
        assert_eq!(inflated.get(idx).is_some(), idx < count, "{idx} of {count}");
    }
    for idx in 0..count.min(4096) {
        let byte = list[usize::try_from(idx / 4).expect("an index")];
        assert_eq!(inflated.get(idx), Some((byte >> (2 * (idx % 4))) & 3));
        assert_eq!(inflated.get(idx), read_entry(list, 2, idx));
    }
    for bits in [1, 2, 4, 8] {
        let total = 8 * list.len() as u64 / u64::from(bits);
        assert!(read_entry(list, bits, total - 1).is_some());
        assert!(read_entry(list, bits, total).is_none());
    }
}

fn adler32(data: &[u8]) -> u32 {
    let (mut a, mut b) = (1_u32, 0_u32);
    for byte in data {
        a = (a + u32::from(*byte)) % 65_521;
        b = (b + a) % 65_521;
    }
    (b << 16) | a
}

fn zlib_stored(list: &[u8]) -> Vec<u8> {
    let length = u16::try_from(list.len()).expect("a block of at most 65535 bytes");
    let mut stream = vec![0x78, 0x01, 0x01];
    stream.extend_from_slice(&length.to_le_bytes());
    stream.extend_from_slice(&(!length).to_le_bytes());
    stream.extend_from_slice(list);
    stream.extend_from_slice(&adler32(list).to_be_bytes());
    stream
}

fn built(list: &[u8]) {
    let es = base64url::encode(&[0x11; 32]);
    let ml = base64url::encode(&[0x22; 32]);
    let lst = base64url::encode(&zlib_stored(list));
    let header = |alg: &str, kid: &str| {
        base64url::encode(format!("{{\"alg\":\"{alg}\",\"kid\":\"{kid}\",\"typ\":\"statuslist+jwt\"}}").as_bytes())
    };
    let status_list = format!("\"status_list\":{{\"bits\":2,\"lst\":\"{lst}\"}}");
    let compact = format!(
        "{}.{}.{}",
        header("ES256", &es),
        base64url::encode(
            format!(
                "{{\"exp\":1793620800,\"iat\":1793534400,{status_list},\"sub\":\"https://status.example.test/l\"}}"
            )
            .as_bytes()
        ),
        base64url::encode(&[7; 64])
    );
    let token = StatusListToken::parse(compact.as_bytes()).expect("a built compact token");
    let inflated = token.inflate().expect("a built list inflates");
    assert_eq!(inflated.bytes(), list);
    let policy = format!(
        "\"sig_policy\":{{\"signers\":[{{\"alg\":\"ES256\",\"kid\":\"{es}\"}},{{\"alg\":\"ML-DSA-65\",\"kid\":\"{ml}\"}}]}}"
    );
    let payload = base64url::encode(
        format!(
            "{{\"exp\":1793620800,\"iat\":1793534400,{policy},{status_list},\"sub\":\"https://status.example.test/l\"}}"
        )
        .as_bytes(),
    );
    let general = format!(
        "{{\"payload\":\"{payload}\",\"signatures\":[{{\"protected\":\"{}\",\"signature\":\"{}\"}},{{\"protected\":\"{}\",\"signature\":\"{}\"}}]}}",
        header("ES256", &es),
        base64url::encode(&[7; 64]),
        header("ML-DSA-65", &ml),
        base64url::encode(&[8; 3309])
    );
    let other = StatusListToken::parse(general.as_bytes()).expect("a built General token");
    assert_eq!(other.inflate().expect("a built list inflates"), inflated);
    entries(&inflated);
}
