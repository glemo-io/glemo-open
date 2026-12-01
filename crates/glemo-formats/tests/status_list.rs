//! The status list token of draft-ietf-oauth-status-list-21 as the receipt profile reads it: both serializations, the
//! header and claims rules, and the compressed list, with the known answers of the draft.
//!
//! Tokens are built with the structure and the encodings of real ones, signatures of the right length included, and
//! carry no valid signature: the verification core checks signatures. Lists are compressed with the deflate side of
//! `miniz_oxide`, which the crate depends on with the `with-alloc` feature, and the lists of the draft are constants.

extern crate alloc;

#[path = "status_list/appendix_c.rs"]
mod appendix_c;

use alloc::collections::BTreeMap;
use glemo_formats::header::Alg;
use glemo_formats::status_list::{
    MAX_LIFETIME, MAX_LIST_BYTES, MAX_TOKEN_BYTES, StatusList, StatusListToken, StatusTokenReason,
    TYP, TokenForm, read_entry,
};
use glemo_formats::{Code, FormatError, base64url};
use miniz_oxide::deflate::{compress_to_vec, compress_to_vec_zlib};
use miniz_oxide::inflate::decompress_to_vec_zlib;

const SUB: &str = "https://status.example.test/lists/2026-12/01";
const IAT: u64 = 1_793_534_400;
const EXP: u64 = IAT + 86_400;
const ES256_SIGNATURE: [u8; 64] = [7; 64];
const ML_DSA_65_SIGNATURE: [u8; 3309] = [8; 3309];
const LIST: [u8; 3] = [0xc9, 0x44, 0xf9];

fn b64(bytes: &[u8]) -> String {
    base64url::encode(bytes)
}

fn es_kid() -> String {
    b64(&[0x11; 32])
}

fn ml_kid() -> String {
    b64(&[0x22; 32])
}

fn quoted(text: &str) -> String {
    format!("\"{text}\"")
}

#[derive(Clone)]
struct Json(BTreeMap<String, String>);

impl Json {
    fn new(members: &[(&str, String)]) -> Self {
        Self(
            members
                .iter()
                .map(|(name, value)| ((*name).to_owned(), value.clone()))
                .collect(),
        )
    }

    fn set(mut self, name: &str, value: &str) -> Self {
        self.0.insert(name.to_owned(), value.to_owned());
        self
    }

    fn without(mut self, name: &str) -> Self {
        self.0.remove(name);
        self
    }

    fn text(&self) -> String {
        let members: Vec<String> = self
            .0
            .iter()
            .map(|(name, value)| format!("\"{name}\":{value}"))
            .collect();
        format!("{{{}}}", members.join(","))
    }
}

fn zlib(list: &[u8]) -> String {
    b64(&compress_to_vec_zlib(list, 9))
}

fn status_list(lst: &str) -> String {
    format!("{{\"bits\":2,\"lst\":\"{lst}\"}}")
}

fn header(alg: &str, kid: &str) -> Json {
    Json::new(&[
        ("alg", quoted(alg)),
        ("kid", quoted(kid)),
        ("typ", quoted(TYP)),
    ])
}

fn es_header() -> Json {
    header("ES256", &es_kid())
}

fn ml_header() -> Json {
    header("ML-DSA-65", &ml_kid())
}

fn policy() -> String {
    format!(
        "{{\"min_pq_from\":\"2026-11-01\",\"required_algs\":[\"ES256\",\"ML-DSA-65\"],\"signers\":[{{\"alg\":\"ES256\",\"kid\":\"{}\"}},{{\"alg\":\"ML-DSA-65\",\"kid\":\"{}\"}}]}}",
        es_kid(),
        ml_kid()
    )
}

fn payload() -> Json {
    Json::new(&[
        ("sub", quoted(SUB)),
        ("iat", IAT.to_string()),
        ("exp", EXP.to_string()),
        ("ttl", "3600".to_owned()),
        ("status_list", status_list(&zlib(&LIST))),
    ])
}

fn general_payload() -> Json {
    payload().set("sig_policy", &policy())
}

fn compact_raw(header: &str, payload: &str, signature: &[u8]) -> Vec<u8> {
    format!(
        "{}.{}.{}",
        b64(header.as_bytes()),
        b64(payload.as_bytes()),
        b64(signature)
    )
    .into_bytes()
}

fn compact_with(header: &Json, payload: &Json) -> Vec<u8> {
    compact_raw(&header.text(), &payload.text(), &ES256_SIGNATURE)
}

fn valid_compact() -> Vec<u8> {
    compact_with(&es_header(), &payload())
}

fn entry(protected: &str, signature: &[u8], extra: &str) -> String {
    format!(
        "{{\"protected\":\"{}\",\"signature\":\"{}\"{extra}}}",
        b64(protected.as_bytes()),
        b64(signature)
    )
}

fn es_entry(extra: &str) -> String {
    entry(&es_header().text(), &ES256_SIGNATURE, extra)
}

fn ml_entry(extra: &str) -> String {
    entry(&ml_header().text(), &ML_DSA_65_SIGNATURE, extra)
}

fn general_raw(payload: &str, entries: &[String], extra: &str) -> Vec<u8> {
    format!(
        "{{\"payload\":\"{}\",\"signatures\":[{}]{extra}}}",
        b64(payload.as_bytes()),
        entries.join(",")
    )
    .into_bytes()
}

fn general_with(first: &Json, second: &Json, payload: &Json) -> Vec<u8> {
    general_raw(
        &payload.text(),
        &[
            entry(&first.text(), &ES256_SIGNATURE, ""),
            entry(&second.text(), &ML_DSA_65_SIGNATURE, ""),
        ],
        "",
    )
}

fn valid_general() -> Vec<u8> {
    general_with(&es_header(), &ml_header(), &general_payload())
}

fn rejected(token: &[u8], reason: StatusTokenReason) {
    let error = StatusListToken::parse(token).expect_err("a rejected token");
    assert_eq!(error, FormatError::StatusToken(reason));
    assert_eq!(error.code(), Code::StatusToken);
}

fn rejected_text(token: &str, reason: StatusTokenReason) {
    rejected(token.as_bytes(), reason);
}

fn accepted(token: &[u8]) -> StatusListToken {
    StatusListToken::parse(token).expect("an accepted token")
}

fn all_forms(change: impl Fn(Json) -> Json, reason: StatusTokenReason) {
    rejected(&compact_with(&change(es_header()), &payload()), reason);
    rejected(
        &general_with(&change(es_header()), &ml_header(), &general_payload()),
        reason,
    );
    rejected(
        &general_with(&es_header(), &change(ml_header()), &general_payload()),
        reason,
    );
}

fn both_payloads(change: impl Fn(Json) -> Json, reason: StatusTokenReason) {
    rejected(&compact_with(&es_header(), &change(payload())), reason);
    rejected(
        &general_with(&es_header(), &ml_header(), &change(general_payload())),
        reason,
    );
}

fn inflated(token: &StatusListToken) -> StatusList {
    token.inflate().expect("a list that inflates")
}

fn with_list(lst: &str) -> Json {
    payload().set("status_list", &status_list(lst))
}

/// `lst` is refused with `reason`: by `parse` when the text is not base64url, and otherwise only when the list is
/// inflated, which `parse` leaves to the caller.
fn list_rejected(lst: &str, reason: StatusTokenReason) {
    let tokens = [
        compact_with(
            &es_header(),
            &payload().set("status_list", &status_list(lst)),
        ),
        general_with(
            &es_header(),
            &ml_header(),
            &general_payload().set("status_list", &status_list(lst)),
        ),
    ];
    for token in tokens {
        if reason == StatusTokenReason::ListEncoding {
            rejected(&token, reason);
        } else {
            let error = accepted(&token).inflate().expect_err("a rejected list");
            assert_eq!(error, FormatError::StatusToken(reason));
            assert_eq!(error.code(), Code::StatusToken);
        }
    }
}

fn stream(compressed: &[u8]) -> String {
    b64(compressed)
}

#[test]
fn reads_the_two_bit_example_of_the_draft() {
    let expected = [1, 2, 0, 3, 0, 1, 0, 1, 1, 2, 3, 3];
    for (idx, value) in (0_u64..).zip(expected) {
        assert_eq!(
            read_entry(&[0xc9, 0x44, 0xf9], 2, idx),
            Some(value),
            "{idx}"
        );
    }
    assert_eq!(read_entry(&[0xc9, 0x44, 0xf9], 2, 12), None);
    let compressed = [
        0x78, 0xda, 0x3b, 0xe9, 0xf2, 0x13, 0x00, 0x03, 0xdf, 0x02, 0x07,
    ];
    assert_eq!(
        decompress_to_vec_zlib(&compressed).expect("a zlib stream"),
        [0xc9, 0x44, 0xf9]
    );
    let token = accepted(&compact_with(
        &es_header(),
        &payload().set("status_list", &status_list(&stream(&compressed))),
    ));
    let list = inflated(&token);
    assert_eq!(list.bytes(), [0xc9, 0x44, 0xf9]);
    assert_eq!(list.entries(), 12);
    for (idx, value) in (0_u64..).zip(expected) {
        assert_eq!(list.get(idx), Some(value), "{idx}");
    }
    assert_eq!(list.get(12), None);
}

#[test]
fn reads_the_one_bit_example_of_the_draft() {
    let expected = [1, 0, 0, 1, 1, 1, 0, 1, 1, 1, 0, 0, 0, 1, 0, 1];
    for (idx, value) in (0_u64..).zip(expected) {
        assert_eq!(read_entry(&[0xb9, 0xa3], 1, idx), Some(value), "{idx}");
    }
    assert_eq!(read_entry(&[0xb9, 0xa3], 1, 16), None);
    let compressed = [0x78, 0xda, 0xdb, 0xb9, 0x18, 0x00, 0x02, 0x17, 0x01, 0x5d];
    assert_eq!(
        decompress_to_vec_zlib(&compressed).expect("a zlib stream"),
        [0xb9, 0xa3]
    );
}

/// Builds the bytes of a list with `bits` per entry from the entries that the draft lists, with a bit-by-bit loop that
/// shares nothing with the reader.
fn bytes_of(bits: u32, entries: &[(u64, u8)], len: usize) -> Vec<u8> {
    let mut bytes = vec![0_u8; len];
    for &(idx, value) in entries {
        for offset in 0..bits {
            let position = idx * u64::from(bits) + u64::from(offset);
            if (value >> offset) & 1 == 1 {
                bytes[usize::try_from(position >> 3).expect("an index")] |= 1 << (position & 7);
            }
        }
    }
    bytes
}

fn values_of(entries: &[(u64, u8)], count: u64) -> Vec<u8> {
    let mut values = vec![0_u8; usize::try_from(count).expect("a count")];
    for &(idx, value) in entries {
        values[usize::try_from(idx).expect("an index")] = value;
    }
    values
}

fn appendix_list(lst: &str, bits: u32, entries: &[(u64, u8)], len: usize) -> Vec<u8> {
    let inflated =
        decompress_to_vec_zlib(&base64url::decode(lst).expect("base64url")).expect("a zlib stream");
    assert_eq!(inflated.len(), len);
    assert_eq!(inflated, bytes_of(bits, entries, len));
    inflated
}

fn every_entry_is_read(list: &[u8], bits: u8, entries: &[(u64, u8)]) {
    let count = (u64::try_from(list.len()).expect("a length") << 3) >> u64::from(bits).ilog2();
    let values = values_of(entries, count);
    for (idx, value) in (0..count).zip(values) {
        assert_eq!(
            read_entry(list, bits, idx),
            Some(value),
            "{bits} bits, entry {idx}"
        );
    }
    assert_eq!(read_entry(list, bits, count), None);
}

#[test]
fn reads_the_one_bit_list_of_appendix_c_1() {
    let list = appendix_list(
        appendix_c::ONE_BIT_LST,
        1,
        &appendix_c::ONE_BIT_ENTRIES,
        131_072,
    );
    every_entry_is_read(&list, 1, &appendix_c::ONE_BIT_ENTRIES);
}

#[test]
fn inflates_the_two_bit_list_of_appendix_c_2() {
    let entries = appendix_c::TWO_BIT_ENTRIES;
    assert_eq!(
        entries.map(|(_, value)| value),
        [1, 2, 1, 3, 1, 1, 2, 1, 1, 2, 3]
    );
    let expected = bytes_of(2, &entries, 262_144);
    let token = accepted(&compact_with(
        &es_header(),
        &payload().set("status_list", &status_list(appendix_c::TWO_BIT_LST)),
    ));
    let list = inflated(&token);
    assert_eq!(list.bytes().len(), 262_144);
    assert_eq!(list.bytes(), expected);
    assert_eq!(list.entries(), 1_048_576);
    for (idx, value) in (0..list.entries()).zip(values_of(&entries, list.entries())) {
        assert_eq!(list.get(idx), Some(value), "{idx}");
    }
    assert_eq!(list.get(1_048_576), None);
    let general = accepted(&general_with(
        &es_header(),
        &ml_header(),
        &general_payload().set("status_list", &status_list(appendix_c::TWO_BIT_LST)),
    ));
    assert_eq!(inflated(&general).bytes(), expected);
}

#[test]
fn reads_the_four_bit_list_of_appendix_c_3() {
    let list = appendix_list(
        appendix_c::FOUR_BIT_LST,
        4,
        &appendix_c::FOUR_BIT_ENTRIES,
        524_288,
    );
    every_entry_is_read(&list, 4, &appendix_c::FOUR_BIT_ENTRIES);
}

#[test]
fn reads_the_eight_bit_list_of_appendix_c_4() {
    let list = appendix_list(
        appendix_c::EIGHT_BIT_LST,
        8,
        &appendix_c::EIGHT_BIT_ENTRIES,
        1_048_576,
    );
    every_entry_is_read(&list, 8, &appendix_c::EIGHT_BIT_ENTRIES);
    assert_eq!(list.len(), MAX_LIST_BYTES);
}

#[test]
fn a_list_of_exactly_the_limit_is_accepted_and_one_byte_more_is_not() {
    let at_limit = vec![0_u8; MAX_LIST_BYTES];
    let token = accepted(&compact_with(&es_header(), &with_list(&zlib(&at_limit))));
    let list = inflated(&token);
    assert_eq!(list.bytes().len(), MAX_LIST_BYTES);
    assert_eq!(list.entries(), 4_194_304);
    assert_eq!(list.get(4_194_303), Some(0));
    assert_eq!(list.get(4_194_304), None);
    let beyond = vec![0_u8; MAX_LIST_BYTES + 1];
    list_rejected(&zlib(&beyond), StatusTokenReason::ListTooLarge);
}

#[test]
fn a_list_that_inflates_far_beyond_the_limit_from_a_few_bytes_is_refused() {
    for size in [MAX_LIST_BYTES + 2, 4 * MAX_LIST_BYTES, 16 * MAX_LIST_BYTES] {
        let compressed = compress_to_vec_zlib(&vec![0_u8; size], 9);
        assert!(compressed.len() < 40_000, "{}", compressed.len());
        list_rejected(&stream(&compressed), StatusTokenReason::ListTooLarge);
    }
}

#[test]
fn reads_a_valid_compact_token() {
    let token = accepted(&valid_compact());
    assert_eq!(token.form(), TokenForm::Compact);
    assert_eq!(token.sub(), SUB);
    assert_eq!(token.iat(), IAT);
    assert_eq!(token.exp(), EXP);
    assert_eq!(token.ttl(), Some(3600));
    let list = inflated(&token);
    assert_eq!(list.entries(), 12);
    assert_eq!(list.get(11), Some(3));
    assert_eq!(list.get(12), None);
    let [signature] = token.signatures() else {
        panic!("one signature");
    };
    assert_eq!(signature.alg(), Alg::Es256);
    assert_eq!(signature.kid(), es_kid());
    assert_eq!(signature.signature(), ES256_SIGNATURE);
    let text = String::from_utf8(valid_compact()).expect("text");
    let (signing_input, _) = text.rsplit_once('.').expect("a dot");
    assert_eq!(signature.signing_input(), signing_input.as_bytes());
}

#[test]
fn reads_a_valid_general_token() {
    let token = accepted(&valid_general());
    assert_eq!(token.form(), TokenForm::General);
    assert_eq!(token.sub(), SUB);
    assert_eq!(token.iat(), IAT);
    assert_eq!(token.exp(), EXP);
    assert_eq!(token.ttl(), Some(3600));
    assert_eq!(inflated(&token).entries(), 12);
    let [first, second] = token.signatures() else {
        panic!("two signatures");
    };
    assert_eq!((first.alg(), first.kid()), (Alg::Es256, es_kid().as_str()));
    assert_eq!(
        (second.alg(), second.kid()),
        (Alg::MlDsa65, ml_kid().as_str())
    );
    assert_eq!(first.signature(), ES256_SIGNATURE);
    assert_eq!(second.signature(), ML_DSA_65_SIGNATURE);
    let payload_b64 = b64(general_payload().text().as_bytes());
    assert_eq!(
        first.signing_input(),
        format!("{}.{payload_b64}", b64(es_header().text().as_bytes())).as_bytes()
    );
    assert_eq!(
        second.signing_input(),
        format!("{}.{payload_b64}", b64(ml_header().text().as_bytes())).as_bytes()
    );
}

#[test]
fn a_token_without_ttl_has_none() {
    assert_eq!(
        accepted(&compact_with(&es_header(), &payload().without("ttl"))).ttl(),
        None
    );
    let general = general_with(
        &es_header(),
        &ml_header(),
        &general_payload().without("ttl"),
    );
    assert_eq!(accepted(&general).ttl(), None);
}

#[test]
fn whitespace_around_the_whole_input_is_ignored_and_whitespace_inside_a_compact_token_is_not() {
    for padding in [" ", "\n", "\r\n", "\t", " \n\t\r\x0c "] {
        for token in [valid_compact(), valid_general()] {
            let text = String::from_utf8(token.clone()).expect("text");
            let padded = format!("{padding}{text}{padding}");
            assert_eq!(accepted(padded.as_bytes()), accepted(&token), "{padding:?}");
        }
    }
    let text = String::from_utf8(valid_compact()).expect("text");
    for inside in [
        text.replacen('.', " .", 1),
        text.replacen('.', ".\n", 1),
        format!("{} {}", &text[..10], &text[10..]),
        format!("{}\t{}", &text[..text.len() - 5], &text[text.len() - 5..]),
    ] {
        rejected_text(&inside, StatusTokenReason::Encoding);
    }
    for outside in ["\x0b", "\u{a0}", "\0"] {
        rejected_text(&format!("{outside}{text}"), StatusTokenReason::Encoding);
    }
}

#[test]
fn a_token_over_one_mebibyte_is_refused_before_anything_is_read() {
    assert_eq!(MAX_TOKEN_BYTES, 1024 * 1024);
    rejected(
        &vec![b'{'; MAX_TOKEN_BYTES + 1],
        StatusTokenReason::TooLarge,
    );
    rejected(
        &vec![b'a'; MAX_TOKEN_BYTES + 1],
        StatusTokenReason::TooLarge,
    );
    rejected(
        &vec![b' '; MAX_TOKEN_BYTES + 1],
        StatusTokenReason::TooLarge,
    );
    rejected(&vec![b'a'; MAX_TOKEN_BYTES], StatusTokenReason::Parts);
    rejected(&vec![b'{'; MAX_TOKEN_BYTES], StatusTokenReason::Json);
}

#[test]
fn a_compact_token_has_exactly_three_non_padded_parts() {
    let text = String::from_utf8(valid_compact()).expect("text");
    let (signing_input, signature) = text.rsplit_once('.').expect("a dot");
    let (header, payload) = signing_input.split_once('.').expect("a dot");
    rejected_text(signing_input, StatusTokenReason::Parts);
    rejected_text(header, StatusTokenReason::Parts);
    rejected_text("", StatusTokenReason::Parts);
    rejected_text("   ", StatusTokenReason::Parts);
    rejected_text(&format!("{text}.{signature}"), StatusTokenReason::Parts);
    rejected_text(&format!("{text}."), StatusTokenReason::Parts);
    rejected_text(&format!(".{text}"), StatusTokenReason::Parts);
    rejected_text(
        &format!("{header}.{payload}.{signature}="),
        StatusTokenReason::Encoding,
    );
    rejected_text(
        &format!("{header}=.{payload}.{signature}"),
        StatusTokenReason::Encoding,
    );
    rejected_text(
        &format!("{header}.{payload}==.{signature}"),
        StatusTokenReason::Encoding,
    );
    rejected_text(
        &format!("{header}.{payload}.{signature}+"),
        StatusTokenReason::Encoding,
    );
    rejected_text(
        &format!("{header}.{payload}/.{signature}"),
        StatusTokenReason::Encoding,
    );
}

#[test]
fn text_that_is_not_utf_8_is_not_a_token() {
    let mut compact = valid_compact();
    compact.insert(3, 0xff);
    rejected(&compact, StatusTokenReason::Encoding);
    rejected(&[0xff, 0xfe, 0xfd], StatusTokenReason::Encoding);
    let mut general = valid_general();
    general.insert(3, 0xff);
    rejected(&general, StatusTokenReason::Json);
    let header = b"{\"alg\":\"ES256\",\"kid\":\"\xff\",\"typ\":\"statuslist+jwt\"}";
    let token = [
        b64(header),
        b64(payload().text().as_bytes()),
        b64(&ES256_SIGNATURE),
    ]
    .join(".");
    rejected_text(&token, StatusTokenReason::Json);
}

#[test]
fn a_compact_signature_has_the_64_bytes_of_es256() {
    for length in [0, 1, 63, 65, 96, 3309] {
        let token = compact_raw(&es_header().text(), &payload().text(), &vec![7; length]);
        rejected(&token, StatusTokenReason::Signature);
    }
}

#[test]
fn a_general_token_has_exactly_two_signatures_es256_then_ml_dsa_65() {
    let payload = general_payload().text();
    rejected(
        &general_raw(&payload, &[es_entry("")], ""),
        StatusTokenReason::SignatureCount,
    );
    rejected(
        &general_raw(&payload, &[ml_entry("")], ""),
        StatusTokenReason::SignatureCount,
    );
    rejected(
        &general_raw(&payload, &[], ""),
        StatusTokenReason::SignatureCount,
    );
    rejected(
        &general_raw(&payload, &[es_entry(""), ml_entry(""), es_entry("")], ""),
        StatusTokenReason::SignatureCount,
    );
    rejected(
        &general_raw(&payload, &[es_entry(""), ml_entry(""), ml_entry("")], ""),
        StatusTokenReason::SignatureCount,
    );
}

#[test]
fn a_general_token_with_its_signatures_swapped_is_refused() {
    let payload = general_payload().text();
    rejected(
        &general_raw(&payload, &[ml_entry(""), es_entry("")], ""),
        StatusTokenReason::SignatureOrder,
    );
    rejected(
        &general_with(&ml_header(), &es_header(), &general_payload()),
        StatusTokenReason::SignatureOrder,
    );
    let swapped_policy = general_payload().set(
        "sig_policy",
        &format!(
            "{{\"signers\":[{{\"alg\":\"ML-DSA-65\",\"kid\":\"{}\"}},{{\"alg\":\"ES256\",\"kid\":\"{}\"}}]}}",
            ml_kid(),
            es_kid()
        ),
    );
    rejected(
        &general_with(&es_header(), &ml_header(), &swapped_policy),
        StatusTokenReason::SigPolicy,
    );
}

#[test]
fn a_general_signature_has_the_length_of_its_algorithm() {
    let payload = general_payload().text();
    for length in [0, 63, 65, 3309] {
        let entries = [
            entry(&es_header().text(), &vec![7; length], ""),
            ml_entry(""),
        ];
        rejected(
            &general_raw(&payload, &entries, ""),
            StatusTokenReason::Signature,
        );
    }
    for length in [0, 64, 3308, 3310, 6618] {
        let entries = [
            es_entry(""),
            entry(&ml_header().text(), &vec![8; length], ""),
        ];
        rejected(
            &general_raw(&payload, &entries, ""),
            StatusTokenReason::Signature,
        );
    }
}

#[test]
fn a_general_token_has_the_structure_of_a_jws_object() {
    let payload = general_payload().text();
    let payload_b64 = b64(payload.as_bytes());
    let entries = format!("[{},{}]", es_entry(""), ml_entry(""));
    for text in [
        format!("{{\"signatures\":{entries}}}"),
        format!("{{\"payload\":1,\"signatures\":{entries}}}"),
        format!("{{\"payload\":null,\"signatures\":{entries}}}"),
        format!("{{\"payload\":\"{payload_b64}\"}}"),
        format!("{{\"payload\":\"{payload_b64}\",\"signatures\":{{}}}}"),
        format!("{{\"payload\":\"{payload_b64}\",\"signatures\":\"x\"}}"),
        format!("{{\"payload\":\"{payload_b64}\",\"signatures\":[1,2]}}"),
        format!("{{\"payload\":\"{payload_b64}\",\"signatures\":[[],[]]}}"),
        format!(
            "{{\"payload\":\"{payload_b64}\",\"signatures\":[{{\"signature\":\"\"}},{{\"signature\":\"\"}}]}}"
        ),
        format!(
            "{{\"payload\":\"{payload_b64}\",\"signatures\":[{{\"protected\":\"\"}},{{\"protected\":\"\"}}]}}"
        ),
        format!(
            "{{\"payload\":\"{payload_b64}\",\"signatures\":[{{\"protected\":1,\"signature\":\"\"}},{{\"protected\":1,\"signature\":\"\"}}]}}"
        ),
    ] {
        rejected_text(&text, StatusTokenReason::Structure);
    }
    for extra in [
        ",\"protected\":\"\"",
        ",\"header\":{}",
        ",\"signature\":\"\"",
        ",\"protected\":1",
    ] {
        rejected(
            &general_raw(&payload, &[es_entry(""), ml_entry("")], extra),
            StatusTokenReason::Structure,
        );
    }
    for header in ["1", "null", "[]", "\"x\""] {
        rejected(
            &general_raw(
                &payload,
                &[es_entry(&format!(",\"header\":{header}")), ml_entry("")],
                "",
            ),
            StatusTokenReason::Structure,
        );
    }
    rejected_text("{\"payload\":\"x\"", StatusTokenReason::Json);
    rejected_text("{", StatusTokenReason::Json);
    rejected_text("{}", StatusTokenReason::Structure);
    let encoded = |protected: &str, signature: &str| {
        format!(
            "{{\"payload\":\"{payload_b64}\",\"signatures\":[{{\"protected\":\"{protected}\",\"signature\":\"{signature}\"}},{}]}}",
            ml_entry("")
        )
    };
    let good = b64(es_header().text().as_bytes());
    rejected_text(
        &encoded(&format!("{good}="), &b64(&ES256_SIGNATURE)),
        StatusTokenReason::Encoding,
    );
    rejected_text(&encoded(&good, "AB"), StatusTokenReason::Encoding);
    rejected_text(&encoded(&good, "a+b"), StatusTokenReason::Encoding);
    rejected_text(
        &format!(
            "{{\"payload\":\"{payload_b64}=\",\"signatures\":[{},{}]}}",
            es_entry(""),
            ml_entry("")
        ),
        StatusTokenReason::Encoding,
    );
}

#[test]
fn a_general_token_ignores_members_it_does_not_define() {
    let payload = general_payload().text();
    let token = accepted(&general_raw(
        &payload,
        &[
            es_entry(",\"x\":[1,{\"y\":null}],\"unprotected\":{\"a\":1}"),
            ml_entry(",\"header\":{\"note\":\"unknown\"}"),
        ],
        ",\"receipts\":[\"r\"],\"disclosures\":[\"d\"],\"kb_jwt\":\"k\"",
    ));
    assert_eq!(
        inflated(&accepted(&valid_general())).bytes(),
        inflated(&token).bytes()
    );
    assert_eq!(token.signatures().len(), 2);
}

#[test]
fn an_unprotected_header_follows_the_rules_of_the_protected_one() {
    let payload = general_payload().text();
    for member in ["x5c", "x5u", "jku", "jwk", "b64"] {
        for value in ["[]", "\"x\"", "null", "{}", "true"] {
            for place in 0..2 {
                let extra = format!(",\"header\":{{\"{member}\":{value}}}");
                let entries = if place == 0 {
                    [es_entry(&extra), ml_entry("")]
                } else {
                    [es_entry(""), ml_entry(&extra)]
                };
                rejected(
                    &general_raw(&payload, &entries, ""),
                    StatusTokenReason::HeaderForbidden,
                );
            }
        }
    }
    for value in ["[]", "[\"x\"]", "\"x\"", "null", "1"] {
        let extra = format!(",\"header\":{{\"crit\":{value}}}");
        rejected(
            &general_raw(&payload, &[es_entry(&extra), ml_entry("")], ""),
            StatusTokenReason::Crit,
        );
        rejected(
            &general_raw(&payload, &[es_entry(""), ml_entry(&extra)], ""),
            StatusTokenReason::Crit,
        );
    }
    for name in ["alg", "kid", "typ"] {
        let extra = format!(",\"header\":{{\"{name}\":\"x\"}}");
        rejected(
            &general_raw(&payload, &[es_entry(&extra), ml_entry("")], ""),
            StatusTokenReason::HeaderRepeated,
        );
        rejected(
            &general_raw(&payload, &[es_entry(""), ml_entry(&extra)], ""),
            StatusTokenReason::HeaderRepeated,
        );
    }
    let protected = es_header().set("cty", "\"c\"").text();
    let entries = [
        entry(&protected, &ES256_SIGNATURE, ",\"header\":{\"cty\":\"c\"}"),
        ml_entry(""),
    ];
    rejected(
        &general_raw(&payload, &entries, ""),
        StatusTokenReason::HeaderRepeated,
    );
}

#[test]
fn the_payload_of_a_general_token_is_canonical() {
    let canonical = general_payload().text();
    let with_space = canonical.replacen(',', ", ", 1);
    let reordered = {
        let mut members: Vec<&str> = vec![
            "\"sub\":\"https://status.example.test/lists/2026-12/01\"",
            "\"ttl\":3600",
        ];
        members.reverse();
        let rest = general_payload().without("sub").without("ttl").text();
        format!("{{{},{}", members.join(","), &rest[1..])
    };
    let escaped = canonical.replacen("status.example", "status\\u002eexample", 1);
    let decimal = canonical.replacen("3600", "3600.0", 1);
    let entries = [es_entry(""), ml_entry("")];
    for text in [
        format!(" {canonical}"),
        format!("{canonical} "),
        with_space,
        reordered,
        escaped,
    ] {
        rejected(
            &general_raw(&text, &entries, ""),
            StatusTokenReason::NotCanonical,
        );
    }
    rejected(
        &general_raw(&decimal, &entries, ""),
        StatusTokenReason::Number,
    );
    accepted(&general_raw(&canonical, &entries, ""));
}

#[test]
fn a_general_token_names_its_two_signers_in_its_sig_policy() {
    let signer = |alg: &str, kid: &str| format!("{{\"alg\":\"{alg}\",\"kid\":\"{kid}\"}}");
    let (es, ml) = (signer("ES256", &es_kid()), signer("ML-DSA-65", &ml_kid()));
    let other = b64(&[0x33; 32]);
    for policy in [
        None,
        Some("null".to_owned()),
        Some("[]".to_owned()),
        Some("\"x\"".to_owned()),
        Some("{}".to_owned()),
        Some("{\"signers\":null}".to_owned()),
        Some("{\"signers\":{}}".to_owned()),
        Some("{\"signers\":[]}".to_owned()),
        Some(format!("{{\"signers\":[{es}]}}")),
        Some(format!("{{\"signers\":[{ml}]}}")),
        Some(format!("{{\"signers\":[{ml},{es}]}}")),
        Some(format!("{{\"signers\":[{es},{ml},{es}]}}")),
        Some(format!("{{\"signers\":[{es},{es}]}}")),
        Some(format!(
            "{{\"signers\":[{es},{}]}}",
            signer("ML-DSA-65", &other)
        )),
        Some(format!(
            "{{\"signers\":[{},{ml}]}}",
            signer("ES256", &other)
        )),
        Some(format!(
            "{{\"signers\":[{es},{}]}}",
            signer("ES256", &ml_kid())
        )),
        Some(format!(
            "{{\"signers\":[{es},{}]}}",
            signer("EdDSA", &ml_kid())
        )),
        Some(format!("{{\"signers\":[{es},{{\"alg\":\"ML-DSA-65\"}}]}}")),
        Some(format!(
            "{{\"signers\":[{es},{{\"kid\":\"{}\"}}]}}",
            ml_kid()
        )),
        Some(format!("{{\"signers\":[{es},1]}}")),
        Some(format!(
            "{{\"signers\":[{es},{{\"alg\":1,\"kid\":\"{}\"}}]}}",
            ml_kid()
        )),
        Some(format!(
            "{{\"signers\":[{es},{{\"alg\":\"ML-DSA-65\",\"kid\":1}}]}}"
        )),
    ] {
        let payload = match &policy {
            None => general_payload().without("sig_policy"),
            Some(policy) => general_payload().set("sig_policy", policy),
        };
        rejected(
            &general_with(&es_header(), &ml_header(), &payload),
            StatusTokenReason::SigPolicy,
        );
    }
    let minimal = general_payload().set("sig_policy", &format!("{{\"signers\":[{es},{ml}]}}"));
    accepted(&general_with(&es_header(), &ml_header(), &minimal));
    let rich = general_payload().set(
        "sig_policy",
        &format!(
            "{{\"signers\":[{{\"alg\":\"ES256\",\"extra\":[1],\"kid\":\"{}\"}},{ml}],\"x\":{{\"y\":1}}}}",
            es_kid()
        ),
    );
    accepted(&general_with(&es_header(), &ml_header(), &rich));
}

#[test]
fn a_compact_token_that_declares_a_sig_policy_is_refused() {
    for policy in ["null", "7", "{}", "{\"signers\":[]}", "\"x\"", &policy()] {
        rejected(
            &compact_with(&es_header(), &payload().set("sig_policy", policy)),
            StatusTokenReason::CompactPolicy,
        );
    }
}

#[test]
fn the_es256_half_of_a_general_token_written_as_a_compact_token_is_refused() {
    let general = accepted(&valid_general());
    let [first, _] = general.signatures() else {
        panic!("two signatures");
    };
    let rewrapped = compact_raw(
        &es_header().text(),
        &general_payload().text(),
        first.signature(),
    );
    let text = String::from_utf8(rewrapped.clone()).expect("text");
    let (signing_input, _) = text.rsplit_once('.').expect("a dot");
    assert_eq!(signing_input.as_bytes(), first.signing_input());
    rejected(&rewrapped, StatusTokenReason::CompactPolicy);
}

#[test]
fn a_compact_token_without_a_sig_policy_is_still_a_compact_token() {
    let token = accepted(&compact_with(&es_header(), &payload()));
    assert_eq!(token.form(), TokenForm::Compact);
    assert_eq!(
        accepted(&compact_with(
            &es_header(),
            &payload().set("signers", &policy())
        ))
        .form(),
        TokenForm::Compact
    );
}

#[test]
fn parse_keeps_the_list_compressed_and_only_inflate_reads_it() {
    let zlib_stream = compress_to_vec_zlib(&LIST, 9);
    let mut checksum = zlib_stream.clone();
    *checksum.last_mut().expect("a byte") ^= 1;
    let mut trailing = zlib_stream.clone();
    trailing.push(0);
    let bomb = compress_to_vec_zlib(&vec![0_u8; 4 * MAX_LIST_BYTES], 9);
    for (bytes, reason) in [
        (&b"not zlib at all"[..], StatusTokenReason::ListNotZlib),
        (&[][..], StatusTokenReason::ListEmpty),
        (&checksum[..], StatusTokenReason::ListChecksum),
        (&trailing[..], StatusTokenReason::ListTrailing),
        (&bomb[..], StatusTokenReason::ListTooLarge),
        (&zlib_stream[..4], StatusTokenReason::ListCorrupt),
    ] {
        for token in [
            compact_with(&es_header(), &with_list(&stream(bytes))),
            general_with(
                &es_header(),
                &ml_header(),
                &general_payload().set("status_list", &status_list(&stream(bytes))),
            ),
        ] {
            let parsed = accepted(&token);
            assert_eq!(parsed.sub(), SUB);
            assert_eq!(
                parsed.inflate(),
                Err(FormatError::StatusToken(reason)),
                "{reason:?}"
            );
        }
    }
    rejected_text(
        &String::from_utf8(compact_with(&es_header(), &with_list("A"))).expect("text"),
        StatusTokenReason::ListEncoding,
    );
}

#[test]
fn the_header_names_the_type_the_algorithm_and_a_thumbprint() {
    all_forms(|header| header.without("typ"), StatusTokenReason::Typ);
    for typ in [
        "\"JWT\"",
        "\"statuslist+cwt\"",
        "\"StatusList+JWT\"",
        "\"STATUSLIST+JWT\"",
        "\"statuslist+jwt \"",
        "\"application/statuslist+jwt\"",
        "\"glemo-receipt+jwt\"",
        "\"\"",
        "null",
        "1",
        "[\"statuslist+jwt\"]",
    ] {
        all_forms(|header| header.set("typ", typ), StatusTokenReason::Typ);
    }
    for alg in [
        "\"ES384\"",
        "\"none\"",
        "\"es256\"",
        "\"HS256\"",
        "\"EdDSA\"",
        "\"RS256\"",
        "\"\"",
        "null",
        "7",
        "[\"ES256\"]",
    ] {
        rejected(
            &compact_with(&es_header().set("alg", alg), &payload()),
            StatusTokenReason::Alg,
        );
    }
    rejected(
        &compact_with(&es_header().without("alg"), &payload()),
        StatusTokenReason::Alg,
    );
    rejected(
        &compact_with(&header("ML-DSA-65", &es_kid()), &payload()),
        StatusTokenReason::Alg,
    );
    for alg in [
        "\"ES384\"",
        "\"none\"",
        "\"ml-dsa-65\"",
        "\"EdDSA\"",
        "\"ML-DSA-44\"",
        "null",
        "7",
    ] {
        rejected(
            &general_with(
                &es_header().set("alg", alg),
                &ml_header(),
                &general_payload(),
            ),
            StatusTokenReason::Alg,
        );
        rejected(
            &general_with(
                &es_header(),
                &ml_header().set("alg", alg),
                &general_payload(),
            ),
            StatusTokenReason::Alg,
        );
    }
    rejected(
        &general_with(
            &es_header().without("alg"),
            &ml_header(),
            &general_payload(),
        ),
        StatusTokenReason::Alg,
    );
    rejected(
        &general_with(
            &es_header(),
            &ml_header().without("alg"),
            &general_payload(),
        ),
        StatusTokenReason::Alg,
    );
    rejected(
        &general_with(&es_header(), &es_header(), &general_payload()),
        StatusTokenReason::SignatureOrder,
    );
    rejected(
        &general_with(&ml_header(), &ml_header(), &general_payload()),
        StatusTokenReason::SignatureOrder,
    );
}

#[test]
fn the_kid_is_a_thirty_two_byte_thumbprint_in_unpadded_base64url() {
    all_forms(|header| header.without("kid"), StatusTokenReason::Kid);
    let thirty_one = b64(&[1; 31]);
    let thirty_three = b64(&[1; 33]);
    let padded = format!("{}=", b64(&[1; 32]));
    let standard = "A".repeat(42) + "+";
    for kid in [
        "null".to_owned(),
        "1".to_owned(),
        "\"\"".to_owned(),
        "[]".to_owned(),
        quoted("not a kid"),
        quoted(&thirty_one),
        quoted(&thirty_three),
        quoted(&padded),
        quoted(&standard),
        quoted(&format!("{} ", es_kid())),
        quoted(&"B".repeat(43)),
    ] {
        all_forms(|header| header.set("kid", &kid), StatusTokenReason::Kid);
    }
}

#[test]
fn a_header_may_not_carry_a_certificate_a_key_a_key_url_an_unencoded_payload_or_crit() {
    for member in ["x5c", "x5u", "jku", "jwk", "b64"] {
        for value in ["[]", "\"x\"", "null", "{}", "false", "true", "1"] {
            all_forms(
                |header| header.set(member, value),
                StatusTokenReason::HeaderForbidden,
            );
        }
    }
    for value in ["[]", "[\"x\"]", "[\"b64\"]", "\"x\"", "null", "1", "{}"] {
        all_forms(|header| header.set("crit", value), StatusTokenReason::Crit);
    }
    for (name, value) in [("cty", "\"x\""), ("zip", "\"DEF\""), ("x", "[1,{\"y\":2}]")] {
        accepted(&compact_with(&es_header().set(name, value), &payload()));
        accepted(&general_with(
            &es_header().set(name, value),
            &ml_header().set(name, value),
            &general_payload(),
        ));
    }
}

#[test]
fn a_header_and_a_payload_are_strict_json_objects() {
    for text in [
        "{",
        "",
        "nul",
        "{\"alg\":\"ES256\",}",
        "{'alg':'ES256'}",
        "\u{feff}{}",
    ] {
        rejected(
            &compact_raw(text, &payload().text(), &ES256_SIGNATURE),
            StatusTokenReason::Json,
        );
        rejected(
            &compact_raw(&es_header().text(), text, &ES256_SIGNATURE),
            StatusTokenReason::Json,
        );
    }
    for text in ["[]", "1", "\"x\"", "null", "true"] {
        rejected(
            &compact_raw(text, &payload().text(), &ES256_SIGNATURE),
            StatusTokenReason::NotObject,
        );
        rejected(
            &compact_raw(&es_header().text(), text, &ES256_SIGNATURE),
            StatusTokenReason::NotObject,
        );
    }
    let duplicate_header = format!(
        "{{\"alg\":\"ES256\",\"alg\":\"ES256\",\"kid\":\"{}\",\"typ\":\"{TYP}\"}}",
        es_kid()
    );
    rejected(
        &compact_raw(&duplicate_header, &payload().text(), &ES256_SIGNATURE),
        StatusTokenReason::DuplicateKey,
    );
    let text = payload()
        .text()
        .replacen("\"sub\"", "\"su\\u0062\":\"x\",\"sub\"", 1);
    rejected(
        &compact_raw(&es_header().text(), &text, &ES256_SIGNATURE),
        StatusTokenReason::DuplicateKey,
    );
    let nested = payload().set(
        "status_list",
        &format!("{{\"bits\":2,\"lst\":\"{}\",\"bits\":2}}", zlib(&LIST)),
    );
    rejected(
        &compact_raw(&es_header().text(), &nested.text(), &ES256_SIGNATURE),
        StatusTokenReason::DuplicateKey,
    );
    let duplicate_payload = "{\"sub\":\"a\",\"sub\":\"b\"}";
    rejected(
        &general_raw(duplicate_payload, &[es_entry(""), ml_entry("")], ""),
        StatusTokenReason::DuplicateKey,
    );
    rejected_text(
        &format!(
            "{{\"payload\":\"x\",\"payload\":\"y\",\"signatures\":[{},{}]}}",
            es_entry(""),
            ml_entry("")
        ),
        StatusTokenReason::DuplicateKey,
    );
    for number in ["1.5", "1.0", "1e3", "-0", "9007199254740992", "1E2"] {
        rejected(
            &compact_with(&es_header().set("x", number), &payload()),
            StatusTokenReason::Number,
        );
        rejected(
            &compact_with(&es_header(), &payload().set("x", number)),
            StatusTokenReason::Number,
        );
    }
}

#[test]
fn a_payload_is_not_read_when_it_is_not_utf_8() {
    let mut payload_text = payload().text().into_bytes();
    payload_text.splice(2..2, [0xc3, 0x28]);
    let token = format!(
        "{}.{}.{}",
        b64(es_header().text().as_bytes()),
        b64(&payload_text),
        b64(&ES256_SIGNATURE)
    );
    rejected_text(&token, StatusTokenReason::Json);
}

#[test]
fn the_payload_has_a_subject_an_issue_time_and_an_expiry() {
    both_payloads(|payload| payload.without("sub"), StatusTokenReason::Sub);
    for sub in ["\"\"", "null", "1", "[]", "{}", "true"] {
        both_payloads(|payload| payload.set("sub", sub), StatusTokenReason::Sub);
    }
    accepted(&compact_with(&es_header(), &payload().set("sub", "\"x\"")));
    both_payloads(|payload| payload.without("iat"), StatusTokenReason::Iat);
    for iat in ["-1", "\"1\"", "null", "[]", "true", "{}"] {
        both_payloads(|payload| payload.set("iat", iat), StatusTokenReason::Iat);
    }
    both_payloads(|payload| payload.without("exp"), StatusTokenReason::Exp);
    for exp in ["-1", "\"1\"", "null", "[]", "true", "{}"] {
        both_payloads(|payload| payload.set("exp", exp), StatusTokenReason::Exp);
    }
    for number in ["1.5", "1e3"] {
        both_payloads(
            |payload| payload.set("iat", number),
            StatusTokenReason::Number,
        );
        both_payloads(
            |payload| payload.set("exp", number),
            StatusTokenReason::Number,
        );
    }
    both_payloads(
        |payload| payload.set("iat", "9007199254740992"),
        StatusTokenReason::Number,
    );
}

#[test]
fn a_token_lives_for_at_most_twenty_four_hours() {
    assert_eq!(MAX_LIFETIME, 86_400);
    let times = |iat: u64, exp: u64| {
        move |payload: Json| {
            payload
                .set("iat", &iat.to_string())
                .set("exp", &exp.to_string())
        }
    };
    both_payloads(times(IAT, IAT), StatusTokenReason::Lifetime);
    both_payloads(times(IAT, IAT - 1), StatusTokenReason::Lifetime);
    both_payloads(times(IAT, 0), StatusTokenReason::Lifetime);
    both_payloads(times(IAT, IAT + 86_401), StatusTokenReason::Lifetime);
    both_payloads(times(0, 86_401), StatusTokenReason::Lifetime);
    both_payloads(times(0, 0), StatusTokenReason::Lifetime);
    for (iat, exp) in [
        (IAT, IAT + 1),
        (IAT, IAT + 86_400),
        (0, 1),
        (0, 86_400),
        (9_007_199_254_740_990, 9_007_199_254_740_991),
    ] {
        let token = accepted(&compact_with(&es_header(), &times(iat, exp)(payload())));
        assert_eq!((token.iat(), token.exp()), (iat, exp));
        let token = accepted(&general_with(
            &es_header(),
            &ml_header(),
            &times(iat, exp)(general_payload()),
        ));
        assert_eq!((token.iat(), token.exp()), (iat, exp));
    }
}

#[test]
fn ttl_is_a_positive_integer_when_present() {
    for ttl in ["0", "-1", "\"60\"", "null", "[]", "true", "{}"] {
        both_payloads(|payload| payload.set("ttl", ttl), StatusTokenReason::Ttl);
    }
    for ttl in ["1.5", "60.0", "1e2"] {
        both_payloads(|payload| payload.set("ttl", ttl), StatusTokenReason::Number);
    }
    for (text, ttl) in [
        ("1", 1),
        ("86400", 86_400),
        ("9007199254740991", 9_007_199_254_740_991),
    ] {
        assert_eq!(
            accepted(&compact_with(&es_header(), &payload().set("ttl", text))).ttl(),
            Some(ttl)
        );
    }
}

#[test]
fn the_status_list_has_two_bits_per_entry_and_a_list() {
    both_payloads(
        |payload| payload.without("status_list"),
        StatusTokenReason::StatusList,
    );
    for value in ["null", "1", "\"x\"", "[]", "true"] {
        both_payloads(
            |payload| payload.set("status_list", value),
            StatusTokenReason::StatusList,
        );
    }
    let lst = zlib(&LIST);
    both_payloads(
        |payload| payload.set("status_list", &format!("{{\"lst\":\"{lst}\"}}")),
        StatusTokenReason::Bits,
    );
    for bits in [
        "0", "1", "3", "4", "8", "16", "-2", "\"2\"", "null", "[2]", "true",
    ] {
        both_payloads(
            |payload| {
                payload.set(
                    "status_list",
                    &format!("{{\"bits\":{bits},\"lst\":\"{lst}\"}}"),
                )
            },
            StatusTokenReason::Bits,
        );
    }
    both_payloads(
        |payload| payload.set("status_list", "{\"bits\":2.0,\"lst\":\"\"}"),
        StatusTokenReason::Number,
    );
    both_payloads(
        |payload| payload.set("status_list", "{\"bits\":2}"),
        StatusTokenReason::Lst,
    );
    for value in ["null", "1", "[]", "{}", "true"] {
        both_payloads(
            |payload| payload.set("status_list", &format!("{{\"bits\":2,\"lst\":{value}}}")),
            StatusTokenReason::Lst,
        );
    }
}

#[test]
fn members_the_profile_does_not_define_are_ignored_wherever_they_are() {
    let status_list = format!(
        "{{\"aggregation_uri\":\"https://status.example.test/aggregate\",\"bits\":2,\"lst\":\"{}\",\"x\":[1,2,{{\"y\":null}}]}}",
        zlib(&LIST)
    );
    let extended = |payload: Json| {
        payload
            .set("status_list", &status_list)
            .set(
                "aggregation_uri",
                "\"https://status.example.test/aggregate\"",
            )
            .set("iss", "\"https://issuer.example.test\"")
            .set("x", "{\"deep\":[[[[1]]]]}")
    };
    assert_eq!(
        inflated(&accepted(&compact_with(&es_header(), &extended(payload())))).bytes(),
        LIST
    );
    assert_eq!(
        inflated(&accepted(&general_with(
            &es_header(),
            &ml_header(),
            &extended(general_payload())
        )))
        .bytes(),
        LIST
    );
}

#[test]
fn nesting_in_an_ignored_member_is_bounded_by_the_json_limit() {
    let nested = |depth: usize| format!("{}1{}", "[".repeat(depth), "]".repeat(depth));
    for depth in [1, 20, 30] {
        accepted(&compact_with(
            &es_header(),
            &payload().set("x", &nested(depth)),
        ));
    }
    for depth in [33, 100, 10_000] {
        both_payloads(
            |payload| payload.set("x", &nested(depth)),
            StatusTokenReason::Json,
        );
    }
    let deep_header = es_header().set("x", &nested(10_000));
    rejected(
        &compact_with(&deep_header, &payload()),
        StatusTokenReason::Json,
    );
    let object = |depth: usize| format!("{}1{}", "{\"a\":".repeat(depth), "}".repeat(depth));
    rejected(
        &compact_with(&es_header(), &payload().set("x", &object(40))),
        StatusTokenReason::Json,
    );
}

#[test]
fn lst_is_unpadded_base64url() {
    let good = zlib(&LIST);
    let padded = format!("{good}{}", "=".repeat(5));
    let mut changed = good.clone();
    changed.push('+');
    for lst in [
        "eNo76fITAAPfAgc=",
        "eNo76fITAAPfAgc==",
        "eNo+6fITAAPfAgc",
        "eNo/6fITAAPfAgc",
        "eNo76fIT AAPfAgc",
        "eNo76fIT\\nAAPfAgc",
        "eNo76fITAAPfAgd",
        "!!!!",
        "é",
        "A",
        &padded,
        &changed,
    ] {
        list_rejected(lst, StatusTokenReason::ListEncoding);
    }
    assert_eq!(good, "eNo76fITAAPfAgc");
}

#[test]
fn an_empty_list_is_refused() {
    list_rejected("", StatusTokenReason::ListEmpty);
    list_rejected(&zlib(&[]), StatusTokenReason::ListEmpty);
    list_rejected(
        &stream(&[0x78, 0x9c, 0x03, 0x00, 0x00, 0x00, 0x00, 0x01]),
        StatusTokenReason::ListEmpty,
    );
}

#[test]
fn a_list_that_is_not_a_zlib_stream_is_refused() {
    let zlib_stream = compress_to_vec_zlib(&LIST, 9);
    let raw = compress_to_vec(&LIST, 9);
    let mut bad_method = zlib_stream.clone();
    bad_method[0] = 0x79;
    let mut large_window = zlib_stream.clone();
    large_window[0] = 0x88;
    let mut bad_check = zlib_stream.clone();
    bad_check[1] ^= 0x01;
    for bytes in [
        &b"hello world, this is not a zlib stream"[..],
        &[0x00],
        &[0x78],
        &[0xff, 0xff, 0xff, 0xff],
        &raw,
        &bad_method,
        &large_window,
        &bad_check,
        &[0x1f, 0x8b, 0x08, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x03],
    ] {
        list_rejected(&stream(bytes), StatusTokenReason::ListNotZlib);
    }
}

#[test]
fn a_zlib_stream_that_asks_for_a_preset_dictionary_is_refused() {
    let flg = (0x20_u8..=0xff)
        .find(|flg| flg & 0x20 != 0 && (0x78_u16 * 256 + u16::from(*flg)).rem_euclid(31) == 0)
        .expect("a check value");
    let mut dictionary = vec![0x78, flg, 0xde, 0xad, 0xbe, 0xef];
    dictionary.extend_from_slice(&compress_to_vec(&LIST, 9));
    dictionary.extend_from_slice(&[0x00, 0x00, 0x00, 0x00]);
    list_rejected(&stream(&dictionary), StatusTokenReason::ListDictionary);
}

#[test]
fn a_zlib_stream_with_a_wrong_checksum_is_refused() {
    let good = compress_to_vec_zlib(&LIST, 9);
    for index in 1..=4 {
        let mut bad = good.clone();
        let at = bad.len() - index;
        bad[at] ^= 0x01;
        list_rejected(&stream(&bad), StatusTokenReason::ListChecksum);
    }
    let without = &good[..good.len() - 4];
    list_rejected(&stream(without), StatusTokenReason::ListCorrupt);
}

#[test]
fn bytes_after_the_end_of_the_zlib_stream_are_refused() {
    let good = compress_to_vec_zlib(&LIST, 9);
    for tail in [
        &[0_u8][..],
        &[0x78, 0x9c],
        &compress_to_vec_zlib(&LIST, 9)[..],
        &[0xff; 100],
    ] {
        let mut longer = good.clone();
        longer.extend_from_slice(tail);
        list_rejected(&stream(&longer), StatusTokenReason::ListTrailing);
    }
}

#[test]
fn corrupt_or_cut_deflate_data_is_refused() {
    let data: Vec<u8> = (0..4096_u32)
        .map(|n| u8::try_from((n * n).rem_euclid(251)).expect("a byte"))
        .collect();
    let good = compress_to_vec_zlib(&data, 9);
    accepted(&compact_with(&es_header(), &with_list(&stream(&good))));
    for cut in [2, 3, good.len() >> 1, good.len() - 5, good.len() - 1] {
        list_rejected(&stream(&good[..cut]), StatusTokenReason::ListCorrupt);
    }
    let mut corrupt = good.clone();
    corrupt[2] = 0xff;
    corrupt[3] = 0xff;
    list_rejected(&stream(&corrupt), StatusTokenReason::ListCorrupt);
    list_rejected(&stream(&[0x78, 0xda]), StatusTokenReason::ListCorrupt);
}

#[test]
fn get_reads_the_last_entry_and_nothing_beyond_it() {
    let token = inflated(&accepted(&valid_compact()));
    assert_eq!(token.entries(), 12);
    assert_eq!(token.get(0), Some(1));
    assert_eq!(token.get(10), Some(3));
    assert_eq!(token.get(11), Some(3));
    assert_eq!(token.get(12), None);
    assert_eq!(token.get(13), None);
    assert_eq!(token.get(1 << 53), None);
    assert_eq!(token.get((1 << 53) - 1), None);
    assert_eq!(token.get(1 << 62), None);
    assert_eq!(token.get(1 << 63), None);
    assert_eq!(token.get((1 << 63) + 6), None);
    assert_eq!(token.get(u64::MAX), None);
    assert_eq!(token.get(u64::MAX >> 1), None);
    assert_eq!(token.get((u64::MAX >> 1) + 1), None);
}

#[test]
fn the_reader_refuses_a_width_the_draft_does_not_define() {
    for bits in [0_u8, 3, 5, 6, 7, 9, 16, 255] {
        assert_eq!(read_entry(&[0xff; 8], bits, 0), None, "{bits}");
    }
    for bits in [1_u8, 2, 4, 8] {
        assert_eq!(read_entry(&[], bits, 0), None);
        assert_eq!(read_entry(&[0xff], bits, u64::MAX), None);
        assert_eq!(read_entry(&[0xff], bits, 1 << 61), None);
    }
    assert_eq!(read_entry(&[0xff], 8, 0), Some(0xff));
    assert_eq!(read_entry(&[0xff], 4, 1), Some(0x0f));
    assert_eq!(read_entry(&[0x80], 1, 7), Some(1));
    assert_eq!(read_entry(&[0x80], 1, 6), Some(0));
    assert_eq!(read_entry(&[0x00, 0x80], 1, 15), Some(1));
    assert_eq!(read_entry(&[0xff, 0x00], 2, 4), Some(0));
    assert_eq!(read_entry(&[0x00, 0x30], 2, 6), Some(3));
}

#[test]
fn every_reason_is_reported_as_e_status_token_with_its_own_message() {
    for (reason, message) in [
        (
            StatusTokenReason::TooLarge,
            "status list token is larger than 1 MiB",
        ),
        (
            StatusTokenReason::Parts,
            "status list token does not have exactly three parts",
        ),
        (
            StatusTokenReason::Encoding,
            "status list token has text that is not canonical unpadded base64url",
        ),
        (
            StatusTokenReason::Json,
            "status list token header or payload is not well-formed JSON",
        ),
        (
            StatusTokenReason::DuplicateKey,
            "status list token repeats a member name",
        ),
        (
            StatusTokenReason::Number,
            "status list token has a number that is not an integer below 2^53",
        ),
        (
            StatusTokenReason::NotObject,
            "status list token header or payload is not a JSON object",
        ),
        (
            StatusTokenReason::Structure,
            "status list token is not a JWS JSON General Serialization object",
        ),
        (
            StatusTokenReason::SignatureCount,
            "status list token does not have exactly two signatures",
        ),
        (
            StatusTokenReason::SignatureOrder,
            "status list token signature has the algorithm of the other position: the order is ES256, then ML-DSA-65",
        ),
        (
            StatusTokenReason::NotCanonical,
            "status list token payload is not in RFC 8785 canonical form",
        ),
        (
            StatusTokenReason::Typ,
            "status list token header typ is missing or is not statuslist+jwt",
        ),
        (
            StatusTokenReason::Alg,
            "status list token header alg is missing or is not the one its position requires",
        ),
        (
            StatusTokenReason::Kid,
            "status list token header kid is missing or is not the base64url of a 32-byte thumbprint",
        ),
        (
            StatusTokenReason::HeaderForbidden,
            "status list token header carries x5c, x5u, jku, jwk or b64",
        ),
        (
            StatusTokenReason::HeaderRepeated,
            "status list token unprotected header repeats a name of the protected header",
        ),
        (
            StatusTokenReason::Crit,
            "status list token header carries crit",
        ),
        (
            StatusTokenReason::Signature,
            "status list token signature does not have the length of its algorithm",
        ),
        (
            StatusTokenReason::SigPolicy,
            "status list token payload has no sig_policy naming the ES256 and ML-DSA-65 signers in order",
        ),
        (
            StatusTokenReason::Sub,
            "status list token claim sub is missing or is not a non-empty string",
        ),
        (
            StatusTokenReason::Iat,
            "status list token claim iat is missing or is not a non-negative integer",
        ),
        (
            StatusTokenReason::Exp,
            "status list token claim exp is missing or is not a non-negative integer",
        ),
        (
            StatusTokenReason::Lifetime,
            "status list token exp is not after iat or is more than 24 hours after it",
        ),
        (
            StatusTokenReason::Ttl,
            "status list token claim ttl is not a positive integer",
        ),
        (
            StatusTokenReason::StatusList,
            "status list token claim status_list is missing or is not an object",
        ),
        (
            StatusTokenReason::Bits,
            "status list token status_list.bits is missing or is not 2",
        ),
        (
            StatusTokenReason::Lst,
            "status list token status_list.lst is missing or is not a string",
        ),
        (
            StatusTokenReason::CompactPolicy,
            "status list token declares a signature policy that the compact form cannot meet",
        ),
        (
            StatusTokenReason::ListEncoding,
            "status list token lst is not canonical unpadded base64url",
        ),
        (
            StatusTokenReason::ListEmpty,
            "status list token list has no entries",
        ),
        (
            StatusTokenReason::ListNotZlib,
            "status list token lst is not a zlib stream",
        ),
        (
            StatusTokenReason::ListDictionary,
            "status list token lst asks for a zlib preset dictionary",
        ),
        (
            StatusTokenReason::ListCorrupt,
            "status list token lst holds corrupt or truncated DEFLATE data",
        ),
        (
            StatusTokenReason::ListChecksum,
            "status list token lst has a wrong Adler-32 checksum",
        ),
        (
            StatusTokenReason::ListTrailing,
            "status list token lst has bytes after the end of the zlib stream",
        ),
        (
            StatusTokenReason::ListTooLarge,
            "status list token list is larger than 1 MiB once decompressed",
        ),
    ] {
        let error = FormatError::StatusToken(reason);
        assert_eq!(error.to_string(), message, "{reason:?}");
        assert_eq!(error.code(), Code::StatusToken, "{reason:?}");
        assert_eq!(error.code().as_str(), "E_STATUS_TOKEN");
    }
}

#[test]
fn the_form_of_the_input_is_told_by_its_first_byte_after_whitespace() {
    assert_eq!(accepted(&valid_compact()).form(), TokenForm::Compact);
    assert_eq!(accepted(&valid_general()).form(), TokenForm::General);
    let mut text = b"  \n".to_vec();
    text.extend_from_slice(&valid_general());
    assert_eq!(accepted(&text).form(), TokenForm::General);
    rejected_text("[]", StatusTokenReason::Parts);
    rejected_text("e30", StatusTokenReason::Parts);
    rejected_text("e30.e30.e30", StatusTokenReason::Signature);
    rejected_text("e30.e30.", StatusTokenReason::Signature);
}
