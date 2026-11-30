//! The JWS General envelope of profile section 2.1 and the protected header rules of sections 2.2 and 3.1.2, as step 1
//! and step 2 of the verification algorithm of section 3.2 apply them.
//!
//! Vectors R-008 (`ES384`), R-010 (wrong `typ`), R-011 (`x5c`), R-012 (unknown `crit`) and R-032 (object over 256 KB)
//! are built here from fixed, public strings; none of them needs a key because rejection happens before any signature
//! is checked.

extern crate alloc;

use alloc::string::String;
use alloc::vec::Vec;
use base64ct::{Base64UrlUnpadded, Encoding};
use glemo_formats::envelope::{Envelope, MAX_ENVELOPE_BYTES};
use glemo_formats::header::{Alg, ProtectedHeader};
use glemo_formats::{Code, FormatError};
use proptest::prelude::*;
use std::thread;

const KID: &str = "NzbLsXh8uDCcd-6MNwXF4W_7noWXFZAfHkxZsRGC9Xs";
const TYP: &str = "glemo-receipt+jwt";
const CTY: &str = "glemo-receipt-claims+json";
const CLAIMS: &str = r#"{"jti":"01890a5d-ac96-774b-bcce-b302099a8057"}"#;

fn b64(bytes: &[u8]) -> String {
    Base64UrlUnpadded::encode_string(bytes)
}

fn json_string(text: &str) -> String {
    format!("\"{text}\"")
}

#[derive(Clone)]
struct Header(Vec<(String, String)>);

impl Header {
    fn with_alg(alg: &str) -> Self {
        Self(vec![
            ("alg".into(), json_string(alg)),
            ("cty".into(), json_string(CTY)),
            ("kid".into(), json_string(KID)),
            ("typ".into(), json_string(TYP)),
        ])
    }

    fn set(mut self, name: &str, raw_json: &str) -> Self {
        self.0.retain(|(key, _)| key != name);
        self.0.push((name.into(), raw_json.into()));
        self
    }

    fn without(mut self, name: &str) -> Self {
        self.0.retain(|(key, _)| key != name);
        self
    }

    fn json(&self) -> String {
        let members: Vec<String> = self
            .0
            .iter()
            .map(|(name, value)| format!("\"{name}\":{value}"))
            .collect();
        format!("{{{}}}", members.join(","))
    }
}

fn es256() -> Header {
    Header::with_alg("ES256")
}

fn ml_dsa() -> Header {
    Header::with_alg("ML-DSA-65")
}

struct Sig {
    protected: String,
    header: Option<String>,
    beside: Option<String>,
}

fn sig(protected: &Header) -> Sig {
    Sig {
        protected: b64(protected.json().as_bytes()),
        header: None,
        beside: None,
    }
}

impl Sig {
    fn with_header(mut self, raw_json: &str) -> Self {
        self.header = Some(raw_json.into());
        self
    }

    /// Raw members (`"name":value`) directly in the signature entry, beside `protected` and `signature`.
    fn with_member(mut self, raw_members: &str) -> Self {
        self.beside = Some(raw_members.into());
        self
    }
}

fn envelope_text(payload: &str, signatures: &[Sig]) -> String {
    let members: Vec<String> = signatures
        .iter()
        .map(|sig| {
            let header = sig
                .header
                .as_ref()
                .map(|raw| format!(",\"header\":{raw}"))
                .unwrap_or_default();
            let beside = sig
                .beside
                .as_ref()
                .map(|raw| format!(",{raw}"))
                .unwrap_or_default();
            format!(
                "{{\"protected\":\"{}\"{header}{beside},\"signature\":\"{}\"}}",
                sig.protected,
                b64(&[0xAA; 64])
            )
        })
        .collect();
    format!(
        "{{\"payload\":\"{}\",\"signatures\":[{}]}}",
        b64(payload.as_bytes()),
        members.join(",")
    )
}

fn valid_text() -> String {
    envelope_text(CLAIMS, &[sig(&es256()), sig(&ml_dsa())])
}

fn parse(text: &str) -> Result<Envelope, FormatError> {
    Envelope::parse(text.as_bytes())
}

fn rejection(text: &str) -> Code {
    parse(text).expect_err("the envelope is rejected").code()
}

fn rejection_of_header(header: &Header) -> Code {
    rejection(&envelope_text(CLAIMS, &[sig(header)]))
}

#[test]
fn parses_a_two_signature_receipt_envelope() {
    let text = valid_text();
    let envelope = parse(&text).expect("a well-formed envelope");
    assert_eq!(envelope.payload(), CLAIMS.as_bytes());
    assert_eq!(envelope.payload_b64(), b64(CLAIMS.as_bytes()));
    let signatures = envelope.signatures();
    assert_eq!(signatures.len(), 2);
    let first = signatures[0].header();
    assert_eq!(first.alg, Alg::Es256);
    assert_eq!(first.kid, KID);
    assert_eq!(first.typ, TYP);
    assert_eq!(first.cty, CTY);
    assert!(first.crit.is_empty());
    assert_eq!(signatures[1].header().alg, Alg::MlDsa65);
    assert_eq!(signatures[0].signature(), &[0xAA; 64][..]);
    assert_eq!(
        signatures[0].protected_b64(),
        b64(es256().json().as_bytes())
    );
}

#[test]
fn signing_input_is_the_received_protected_text_a_dot_and_the_received_payload_text() {
    let envelope = parse(&valid_text()).expect("a well-formed envelope");
    for (index, header) in [es256(), ml_dsa()].iter().enumerate() {
        let expected = format!(
            "{}.{}",
            b64(header.json().as_bytes()),
            b64(CLAIMS.as_bytes())
        );
        assert_eq!(
            envelope.signing_input(index).as_deref(),
            Some(expected.as_bytes())
        );
    }
    assert_eq!(envelope.signing_input(2), None);
}

#[test]
fn accepts_each_algorithm_of_the_closed_list() {
    for (name, alg) in [
        ("ES256", Alg::Es256),
        ("ML-DSA-65", Alg::MlDsa65),
        ("EdDSA", Alg::EdDsa),
    ] {
        let envelope = parse(&envelope_text(CLAIMS, &[sig(&Header::with_alg(name))]))
            .expect("an algorithm of section 3.1.2");
        assert_eq!(envelope.signatures()[0].header().alg, alg);
        assert_eq!(alg.as_str(), name);
        assert_eq!(name.parse::<Alg>(), Ok(alg));
    }
}

#[test]
fn accepts_a_signature_over_an_empty_or_unparseable_payload_because_step_3_judges_it() {
    for payload in ["", "not json"] {
        let envelope = parse(&envelope_text(payload, &[sig(&es256())])).expect("step 1 passes");
        assert_eq!(envelope.payload(), payload.as_bytes());
    }
}

#[test]
fn ignores_members_it_does_not_define_in_the_envelope_the_signature_and_the_protected_header() {
    let protected = es256().set("x-extra", "[1,2,3]");
    let text = format!(
        "{{\"payload\":\"{}\",\"extra\":null,\"signatures\":[{{\"protected\":\"{}\",\"extra\":1,\
         \"signature\":\"{}\"}}]}}",
        b64(CLAIMS.as_bytes()),
        b64(protected.json().as_bytes()),
        b64(&[1; 64])
    );
    assert!(parse(&text).is_ok());
}

#[test]
fn e_parse_without_a_payload() {
    let text = format!(
        "{{\"signatures\":[{{\"protected\":\"{}\",\"signature\":\"AA\"}}]}}",
        b64(es256().json().as_bytes())
    );
    assert_eq!(rejection(&text), Code::Parse);
}

#[test]
fn e_parse_when_the_payload_is_not_a_string() {
    for payload in ["null", "7", "{}", "[]", "true"] {
        let text = format!(
            "{{\"payload\":{payload},\"signatures\":[{{\"protected\":\"{}\",\"signature\":\"AA\"}}]}}",
            b64(es256().json().as_bytes())
        );
        assert_eq!(rejection(&text), Code::Parse, "{payload}");
    }
}

#[test]
fn e_parse_with_empty_missing_or_misshapen_signatures() {
    let payload = b64(CLAIMS.as_bytes());
    for signatures in [
        "[]", "null", "{}", "\"x\"", "7", "[1]", "[null]", "[[]]", "[\"x\"]",
    ] {
        let text = format!("{{\"payload\":\"{payload}\",\"signatures\":{signatures}}}");
        assert_eq!(rejection(&text), Code::Parse, "{signatures}");
    }
    let text = format!("{{\"payload\":\"{payload}\"}}");
    assert_eq!(rejection(&text), Code::Parse);
}

#[test]
fn e_parse_for_the_flattened_and_compact_serializations() {
    let flattened = format!(
        "{{\"payload\":\"{}\",\"protected\":\"{}\",\"signature\":\"AA\"}}",
        b64(CLAIMS.as_bytes()),
        b64(es256().json().as_bytes())
    );
    assert_eq!(rejection(&flattened), Code::Parse);
    let compact = format!(
        "{}.{}.AA",
        b64(es256().json().as_bytes()),
        b64(CLAIMS.as_bytes())
    );
    assert_eq!(rejection(&compact), Code::Parse);
}

#[test]
fn e_parse_when_a_signature_lacks_protected_or_signature() {
    let payload = b64(CLAIMS.as_bytes());
    let protected = b64(es256().json().as_bytes());
    for signature in [
        "{\"signature\":\"AA\"}".to_string(),
        format!("{{\"protected\":\"{protected}\"}}"),
        "{\"protected\":7,\"signature\":\"AA\"}".to_string(),
        format!("{{\"protected\":\"{protected}\",\"signature\":null}}"),
        "{\"protected\":{},\"signature\":\"AA\"}".to_string(),
    ] {
        let text = format!("{{\"payload\":\"{payload}\",\"signatures\":[{signature}]}}");
        assert_eq!(rejection(&text), Code::Parse, "{signature}");
    }
}

#[test]
fn e_parse_for_invalid_base64url_in_payload_protected_or_signature() {
    let good_payload = b64(CLAIMS.as_bytes());
    let good_protected = b64(es256().json().as_bytes());
    for bad in [
        "AA==", "A+A", "A/A", "AB", "A", " AA", "AA\\n", "AA ", "AA.AA",
    ] {
        let in_payload = format!(
            "{{\"payload\":\"{bad}\",\"signatures\":[{{\"protected\":\"{good_protected}\",\"signature\":\"AA\"}}]}}"
        );
        let in_protected = format!(
            "{{\"payload\":\"{good_payload}\",\"signatures\":[{{\"protected\":\"{bad}\",\"signature\":\"AA\"}}]}}"
        );
        let in_signature = format!(
            "{{\"payload\":\"{good_payload}\",\"signatures\":[{{\"protected\":\"{good_protected}\",\"signature\":\"{bad}\"}}]}}"
        );
        for text in [in_payload, in_protected, in_signature] {
            assert_eq!(rejection(&text), Code::Parse, "{bad:?} in {text}");
        }
    }
}

#[test]
fn e_parse_when_the_unprotected_header_is_present_but_not_an_object() {
    for header in ["null", "[]", "\"x\"", "1", "true"] {
        let text = envelope_text(CLAIMS, &[sig(&es256()).with_header(header)]);
        assert_eq!(rejection(&text), Code::Parse, "{header}");
    }
    let on_second = envelope_text(CLAIMS, &[sig(&es256()), sig(&ml_dsa()).with_header("[1]")]);
    assert_eq!(rejection(&on_second), Code::Parse);
}

#[test]
fn e_parse_when_the_protected_header_is_not_a_json_object() {
    for protected in [
        "[]",
        "null",
        "\"x\"",
        "7",
        "",
        "{",
        "{\"alg\":\"ES256\"} x",
        "\u{feff}{}",
    ] {
        let text = format!(
            "{{\"payload\":\"{}\",\"signatures\":[{{\"protected\":\"{}\",\"signature\":\"AA\"}}]}}",
            b64(CLAIMS.as_bytes()),
            b64(protected.as_bytes())
        );
        assert_eq!(rejection(&text), Code::Parse, "{protected:?}");
    }
}

#[test]
fn e_parse_for_a_protected_header_that_repeats_a_member() {
    let protected = format!(
        "{{\"alg\":\"ES256\",\"alg\":\"ES256\",\"cty\":\"{CTY}\",\"kid\":\"{KID}\",\"typ\":\"{TYP}\"}}"
    );
    let text = format!(
        "{{\"payload\":\"{}\",\"signatures\":[{{\"protected\":\"{}\",\"signature\":\"AA\"}}]}}",
        b64(CLAIMS.as_bytes()),
        b64(protected.as_bytes())
    );
    assert_eq!(rejection(&text), Code::Parse);
}

#[test]
fn e_parse_for_a_protected_header_without_a_string_kid() {
    for kid in [None, Some("null"), Some("7"), Some("[]")] {
        let header = match kid {
            None => es256().without("kid"),
            Some(raw) => es256().set("kid", raw),
        };
        assert_eq!(rejection_of_header(&header), Code::Parse, "{kid:?}");
    }
}

#[test]
fn e_parse_for_envelopes_that_are_not_json() {
    for text in [
        &b""[..],
        b"null",
        b"[]",
        b"{",
        b"\xEF\xBB\xBF{}",
        b"\xFF\xFE",
        b"{\"payload\":\"AA\",\"payload\":\"AA\",\"signatures\":[]}",
        b"{\"payload\":\"AA\",\"signatures\":[]} trailing",
    ] {
        assert_eq!(
            Envelope::parse(text).expect_err("rejected").code(),
            Code::Parse,
            "{text:?}"
        );
    }
}

#[test]
fn e_parse_for_a_float_or_oversize_integer_anywhere_in_the_envelope() {
    let protected = b64(es256().json().as_bytes());
    for number in ["1.5", "1e3", "9007199254740992", "-0"] {
        let text = format!(
            "{{\"payload\":\"{}\",\"signatures\":[{{\"protected\":\"{protected}\",\"header\":{{\"n\":{number}}},\
             \"signature\":\"AA\"}}]}}",
            b64(CLAIMS.as_bytes())
        );
        assert_eq!(rejection(&text), Code::Parse, "{number}");
    }
}

#[test]
fn step_1_runs_over_every_signature_before_step_2_inspects_any_header() {
    let wrong_typ = es256().set("typ", "\"JWT\"");
    let text = format!(
        "{{\"payload\":\"{}\",\"signatures\":[{{\"protected\":\"{}\",\"signature\":\"AA\"}},\
         {{\"protected\":\"A+A\",\"signature\":\"AA\"}}]}}",
        b64(CLAIMS.as_bytes()),
        b64(wrong_typ.json().as_bytes())
    );
    assert_eq!(rejection(&text), Code::Parse);
}

#[test]
fn e_size_for_an_object_over_256_kb() {
    assert_eq!(MAX_ENVELOPE_BYTES, 256 * 1024);
    let padding = "a".repeat(257 * 1024);
    let text = envelope_text(
        CLAIMS,
        &[sig(&es256()).with_header(&format!("{{\"padding\":\"{padding}\"}}"))],
    );
    assert!(text.len() > 257 * 1024);
    assert_eq!(rejection(&text), Code::Size);
}

#[test]
fn the_size_limit_is_checked_before_anything_is_parsed() {
    for filler in [
        vec![b'x'; 257 * 1024],
        vec![0xFF; 257 * 1024],
        vec![b'['; 257 * 1024],
        vec![0; 257 * 1024],
    ] {
        assert_eq!(
            Envelope::parse(&filler).expect_err("rejected").code(),
            Code::Size
        );
    }
    assert_eq!(
        Envelope::parse(&vec![b' '; MAX_ENVELOPE_BYTES + 1]).expect_err("rejected"),
        FormatError::Size
    );
}

#[test]
fn an_object_of_exactly_256_kb_is_not_rejected_for_its_size() {
    let probe = envelope_text(CLAIMS, &[sig(&es256()).with_header("{\"padding\":\"\"}")]);
    let padding = "a".repeat(MAX_ENVELOPE_BYTES - probe.len());
    let text = envelope_text(
        CLAIMS,
        &[sig(&es256()).with_header(&format!("{{\"padding\":\"{padding}\"}}"))],
    );
    assert_eq!(text.len(), MAX_ENVELOPE_BYTES);
    assert!(parse(&text).is_ok());
    let one_more = envelope_text(
        CLAIMS,
        &[sig(&es256()).with_header(&format!("{{\"padding\":\"{padding}a\"}}"))],
    );
    assert_eq!(one_more.len(), MAX_ENVELOPE_BYTES + 1);
    assert_eq!(rejection(&one_more), Code::Size);
}

#[test]
fn r_010_e_typ_for_a_wrong_typ() {
    for typ in [
        "\"JWT\"",
        "\"glemo-receipt+JWT\"",
        "\"Glemo-Receipt+jwt\"",
        "\"glemo-receipt+jwt \"",
        "\"glemo-checkpoint+jwt\"",
        "\"dc+sd-jwt\"",
        "\"\"",
        "null",
        "7",
        "[\"glemo-receipt+jwt\"]",
    ] {
        assert_eq!(
            rejection_of_header(&es256().set("typ", typ)),
            Code::Typ,
            "{typ}"
        );
    }
    assert_eq!(rejection_of_header(&es256().without("typ")), Code::Typ);
}

#[test]
fn e_typ_for_a_wrong_or_missing_cty() {
    for cty in [
        "\"application/json\"",
        "\"glemo-receipt-claims+JSON\"",
        "\"\"",
        "null",
        "7",
    ] {
        assert_eq!(
            rejection_of_header(&es256().set("cty", cty)),
            Code::Typ,
            "{cty}"
        );
    }
    assert_eq!(rejection_of_header(&es256().without("cty")), Code::Typ);
}

#[test]
fn every_signature_header_is_checked_not_only_the_first() {
    let envelope = envelope_text(
        CLAIMS,
        &[sig(&es256()), sig(&ml_dsa().set("typ", "\"JWT\""))],
    );
    assert_eq!(rejection(&envelope), Code::Typ);
    let envelope = envelope_text(
        CLAIMS,
        &[
            sig(&es256()),
            sig(&ml_dsa()),
            sig(&es256().set("alg", "\"none\"")),
        ],
    );
    assert_eq!(rejection(&envelope), Code::AlgNotAllowed);
}

#[test]
fn r_008_e_alg_not_allowed_for_es384() {
    assert_eq!(
        rejection_of_header(&Header::with_alg("ES384")),
        Code::AlgNotAllowed
    );
}

#[test]
fn e_alg_not_allowed_for_every_algorithm_outside_the_closed_list() {
    for alg in [
        "ES384",
        "ES512",
        "none",
        "None",
        "NONE",
        "RS256",
        "RS384",
        "RS512",
        "PS256",
        "PS384",
        "PS512",
        "HS256",
        "HS384",
        "HS512",
        "ML-DSA-65-ES256",
        "ML-DSA-44",
        "ML-DSA-87",
        "Ed25519",
        "es256",
        "ES256 ",
        " ES256",
        "ml-dsa-65",
        "EDDSA",
        "",
    ] {
        assert_eq!(
            rejection_of_header(&Header::with_alg(alg)),
            Code::AlgNotAllowed,
            "{alg:?}"
        );
        assert_eq!(
            alg.parse::<Alg>(),
            Err(FormatError::AlgNotAllowed),
            "{alg:?}"
        );
    }
}

#[test]
fn e_alg_not_allowed_when_alg_is_missing_or_not_a_string() {
    assert_eq!(
        rejection_of_header(&es256().without("alg")),
        Code::AlgNotAllowed
    );
    for alg in ["null", "7", "[\"ES256\"]", "{\"a\":1}", "true", "-7"] {
        assert_eq!(
            rejection_of_header(&es256().set("alg", alg)),
            Code::AlgNotAllowed,
            "{alg}"
        );
    }
}

#[test]
fn r_011_e_header_forbidden_for_x5c() {
    let header = es256().set("x5c", "[\"MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEA\"]");
    assert_eq!(rejection_of_header(&header), Code::HeaderForbidden);
}

#[test]
fn e_header_forbidden_for_jku_and_jwk_whatever_their_value() {
    for (name, value) in [
        ("jku", "\"https://keys.example.invalid/jwks.json\""),
        ("jku", "null"),
        ("jwk", "{\"kty\":\"EC\",\"crv\":\"P-256\"}"),
        ("jwk", "{}"),
        ("jwk", "7"),
        ("x5c", "[]"),
        ("x5c", "null"),
    ] {
        assert_eq!(
            rejection_of_header(&es256().set(name, value)),
            Code::HeaderForbidden,
            "{name}"
        );
    }
}

#[test]
fn e_header_forbidden_applies_to_every_algorithm_and_to_later_signatures() {
    for alg in ["ES256", "ML-DSA-65", "EdDSA"] {
        assert_eq!(
            rejection_of_header(&Header::with_alg(alg).set("jwk", "{}")),
            Code::HeaderForbidden,
            "{alg}"
        );
    }
    let envelope = envelope_text(CLAIMS, &[sig(&es256()), sig(&ml_dsa().set("jku", "\"x\""))]);
    assert_eq!(rejection(&envelope), Code::HeaderForbidden);
}

#[test]
fn r_012_e_crit_unsupported_for_an_unknown_critical_header() {
    let header = es256()
        .set("crit", "[\"glemo_unknown\"]")
        .set("glemo_unknown", "1");
    assert_eq!(rejection_of_header(&header), Code::CritUnsupported);
}

#[test]
fn e_crit_unsupported_for_every_critical_list_because_version_1_understands_no_extension() {
    for crit in [
        "[\"b64\"]",
        "[\"exp\"]",
        "[\"glemo_wts\"]",
        "[\"a\",\"b\"]",
        "[]",
        "\"b64\"",
        "[1]",
        "[null]",
        "null",
        "{}",
    ] {
        assert_eq!(
            rejection_of_header(&es256().set("crit", crit)),
            Code::CritUnsupported,
            "{crit}"
        );
    }
}

#[test]
fn checks_a_header_in_the_order_of_step_2_typ_cty_alg_kid_forbidden_members_crit() {
    let all_wrong = Header::with_alg("none")
        .set("typ", "\"JWT\"")
        .set("cty", "\"x\"")
        .set("x5c", "[]")
        .set("crit", "[\"x\"]")
        .without("kid");
    assert_eq!(rejection_of_header(&all_wrong), Code::Typ);
    let all_wrong = all_wrong.set("typ", &json_string(TYP));
    assert_eq!(rejection_of_header(&all_wrong), Code::Typ);
    let all_wrong = all_wrong.set("cty", &json_string(CTY));
    assert_eq!(rejection_of_header(&all_wrong), Code::AlgNotAllowed);
    let all_wrong = all_wrong.set("alg", "\"ES256\"");
    assert_eq!(rejection_of_header(&all_wrong), Code::Parse);
    let all_wrong = all_wrong.set("kid", &json_string(KID));
    assert_eq!(rejection_of_header(&all_wrong), Code::HeaderForbidden);
    let all_wrong = all_wrong.without("x5c");
    assert_eq!(rejection_of_header(&all_wrong), Code::CritUnsupported);
}

#[test]
fn protected_header_parses_on_its_own() {
    let header = ProtectedHeader::parse(es256().json().as_bytes()).expect("a valid header");
    assert_eq!(header.alg, Alg::Es256);
    assert_eq!(header.kid, KID);
    assert_eq!(
        ProtectedHeader::parse(es256().set("typ", "\"x\"").json().as_bytes()),
        Err(FormatError::Typ)
    );
    assert_eq!(ProtectedHeader::parse(b"[]"), Err(FormatError::Parse));
    assert_eq!(ProtectedHeader::parse(b""), Err(FormatError::Parse));
}

#[test]
fn unprotected_members_read_only_from_index_0() {
    let at_0 = "{\"disclosures\":[\"d0\"],\"kb_jwt\":\"k0\",\"receipts\":[\"r0\"]}";
    let at_1 = "{\"kb_jwt\":\"k1\",\"receipts\":[\"r1\"]}";
    let both = parse(&envelope_text(
        CLAIMS,
        &[
            sig(&es256()).with_header(at_0),
            sig(&ml_dsa()).with_header(at_1),
        ],
    ))
    .expect("a well-formed envelope");
    let unprotected = both.unprotected();
    assert_eq!(unprotected.disclosures(), Some(&["d0".to_string()][..]));
    assert_eq!(unprotected.kb_jwt(), Some("k0"));
    assert_eq!(unprotected.receipts(), Some(&["r0".to_string()][..]));
    assert!(both.kb_jwt_misplaced());

    let only_at_1 = parse(&envelope_text(
        CLAIMS,
        &[sig(&es256()), sig(&ml_dsa()).with_header(at_1)],
    ))
    .expect("a well-formed envelope");
    let unprotected = only_at_1.unprotected();
    assert_eq!(unprotected.disclosures(), None);
    assert_eq!(unprotected.kb_jwt(), None);
    assert_eq!(unprotected.receipts(), None);
    assert!(only_at_1.kb_jwt_misplaced());

    let partial = parse(&envelope_text(
        CLAIMS,
        &[
            sig(&es256()).with_header("{\"kb_jwt\":\"k0\"}"),
            sig(&ml_dsa()).with_header(at_1),
        ],
    ))
    .expect("a well-formed envelope");
    assert_eq!(partial.unprotected().kb_jwt(), Some("k0"));
    assert_eq!(partial.unprotected().disclosures(), None);
    assert_eq!(partial.unprotected().receipts(), None);
    assert!(partial.kb_jwt_misplaced());

    let none_later = parse(&envelope_text(
        CLAIMS,
        &[
            sig(&es256()).with_header("{\"kb_jwt\":\"k0\"}"),
            sig(&ml_dsa()).with_header("{\"receipts\":[\"r1\"]}"),
        ],
    ))
    .expect("a well-formed envelope");
    assert!(!none_later.kb_jwt_misplaced());
    let no_headers = parse(&envelope_text(CLAIMS, &[sig(&es256()), sig(&ml_dsa())]))
        .expect("a well-formed envelope");
    assert!(!no_headers.kb_jwt_misplaced());
}

fn three_with_header_at(index: usize, raw_json: &str) -> Vec<Sig> {
    [es256(), ml_dsa(), es256()]
        .iter()
        .enumerate()
        .map(|(position, header)| {
            let entry = sig(header);
            if position == index {
                entry.with_header(raw_json)
            } else {
                entry
            }
        })
        .collect()
}

#[test]
fn a_misshapen_receipts_member_at_other_indexes_is_ignored() {
    let envelope = parse(&envelope_text(
        CLAIMS,
        &[
            sig(&es256()),
            sig(&ml_dsa()).with_header("{\"receipts\":{\"a\":1}}"),
            sig(&es256()).with_header("{\"receipts\":null}"),
        ],
    ))
    .expect("copies of receipts at other indexes are not read");
    assert_eq!(envelope.unprotected().receipts(), None);
    assert!(!envelope.kb_jwt_misplaced());
}

#[test]
fn a_kb_jwt_in_a_later_header_is_recorded_whatever_its_type_and_wherever_it_is() {
    for value in ["\"k1\"", "1", "null", "[]", "{}", "true", "\"\""] {
        let header = format!("{{\"kb_jwt\":{value}}}");
        for position in [1, 2] {
            let signatures = three_with_header_at(position, &header);
            let envelope = parse(&envelope_text(CLAIMS, &signatures))
                .unwrap_or_else(|error| panic!("{header} at {position}: {error:?}"));
            assert!(envelope.kb_jwt_misplaced(), "{header} at {position}");
            assert_eq!(envelope.unprotected().kb_jwt(), None, "{header}");
        }
    }
}

#[test]
fn disclosures_in_a_later_header_are_e_parse_whatever_their_type_and_wherever_they_are() {
    for value in ["[\"d1\"]", "[]", "7", "null", "\"x\"", "{}", "[1]"] {
        let header = format!("{{\"disclosures\":{value}}}");
        for position in [1, 2] {
            let signatures = three_with_header_at(position, &header);
            assert_eq!(
                rejection(&envelope_text(CLAIMS, &signatures)),
                Code::Parse,
                "{header} at {position}"
            );
        }
        let both = [
            sig(&es256()).with_header("{\"disclosures\":[\"d0\"]}"),
            sig(&ml_dsa()).with_header(&header),
        ];
        assert_eq!(
            rejection(&envelope_text(CLAIMS, &both)),
            Code::Parse,
            "{header}"
        );
    }
}

#[test]
fn e_parse_when_an_unprotected_member_at_index_0_has_the_wrong_type() {
    for header in [
        "{\"disclosures\":\"x\"}",
        "{\"disclosures\":[1]}",
        "{\"disclosures\":[[\"a\"]]}",
        "{\"disclosures\":null}",
        "{\"kb_jwt\":1}",
        "{\"kb_jwt\":null}",
        "{\"receipts\":\"x\"}",
        "{\"receipts\":[null]}",
    ] {
        assert_eq!(
            rejection(&envelope_text(CLAIMS, &[sig(&es256()).with_header(header)])),
            Code::Parse,
            "{header}"
        );
    }
}

#[test]
fn an_empty_disclosures_array_is_present_and_empty_not_absent() {
    let envelope = parse(&envelope_text(
        CLAIMS,
        &[sig(&es256()).with_header("{\"disclosures\":[],\"receipts\":[]}")],
    ))
    .expect("a well-formed envelope");
    assert_eq!(envelope.unprotected().disclosures(), Some(&[][..]));
    assert_eq!(envelope.unprotected().receipts(), Some(&[][..]));
}

#[test]
fn nesting_beyond_the_json_limit_is_e_parse_in_a_small_stack() {
    const SMALL_STACK: usize = if cfg!(debug_assertions) {
        64 * 1024
    } else {
        16 * 1024
    };
    for depth in [28_usize, 29, 10_000] {
        let nested = "[".repeat(depth) + &"]".repeat(depth);
        let text = envelope_text(
            CLAIMS,
            &[sig(&es256()).with_header(&format!("{{\"deep\":{nested}}}"))],
        );
        let outcome = thread::Builder::new()
            .stack_size(SMALL_STACK)
            .spawn(move || Envelope::parse(text.as_bytes()).map(|_| ()))
            .expect("the thread starts")
            .join()
            .expect("parsing fits in a small stack");
        if depth <= 28 {
            assert_eq!(outcome, Ok(()));
        } else {
            assert_eq!(outcome, Err(FormatError::Parse), "depth {depth}");
        }
    }
}

fn rejection_of_unprotected(index: usize, raw_json: &str) -> Code {
    let signatures = three_with_header_at(index, raw_json);
    rejection(&envelope_text(CLAIMS, &signatures))
}

#[test]
fn e_header_forbidden_for_x5c_jku_or_jwk_in_the_unprotected_header_of_any_signature() {
    for index in 0..3 {
        for (name, value) in [
            ("x5c", "[\"MIIB\"]"),
            ("x5c", "null"),
            ("jku", "\"https://keys.example.invalid/jwks.json\""),
            ("jwk", "{\"kty\":\"EC\"}"),
            ("jwk", "7"),
        ] {
            assert_eq!(
                rejection_of_unprotected(index, &format!("{{\"{name}\":{value}}}")),
                Code::HeaderForbidden,
                "{name} at index {index}"
            );
        }
    }
}

#[test]
fn e_crit_unsupported_for_crit_in_the_unprotected_header_of_any_signature() {
    for index in 0..3 {
        for crit in ["[\"b64\"]", "[]", "\"b64\"", "null", "7"] {
            assert_eq!(
                rejection_of_unprotected(index, &format!("{{\"crit\":{crit}}}")),
                Code::CritUnsupported,
                "{crit} at index {index}"
            );
        }
    }
}

#[test]
fn e_parse_for_a_name_in_both_the_protected_and_the_unprotected_header_of_a_signature() {
    for index in 0..3 {
        for name in ["alg", "kid", "typ", "cty", "x-extra"] {
            for value in ["\"ES256\"", "\"none\"", "7", "null"] {
                let protected = es256().set("x-extra", "1");
                let mut signatures = vec![sig(&es256()), sig(&ml_dsa()), sig(&es256())];
                signatures[index] = sig(&protected).with_header(&format!("{{\"{name}\":{value}}}"));
                assert_eq!(
                    rejection(&envelope_text(CLAIMS, &signatures)),
                    Code::Parse,
                    "{name}={value} at index {index}"
                );
            }
        }
    }
}

#[test]
fn a_name_may_appear_in_the_unprotected_header_of_one_signature_and_the_protected_header_of_another()
 {
    let protected_with_extra = es256().set("x-extra", "1");
    let envelope = parse(&envelope_text(
        CLAIMS,
        &[
            sig(&es256()).with_header("{\"x-extra\":2,\"x-other\":null}"),
            sig(&protected_with_extra),
        ],
    ));
    assert!(envelope.is_ok(), "{envelope:?}");
}

#[test]
fn unprotected_header_checks_are_ordered_forbidden_then_crit_then_overlap() {
    assert_eq!(
        rejection_of_unprotected(0, "{\"alg\":\"none\",\"crit\":[\"a\"],\"x5c\":[]}"),
        Code::HeaderForbidden
    );
    assert_eq!(
        rejection_of_unprotected(1, "{\"alg\":\"none\",\"crit\":[\"a\"]}"),
        Code::CritUnsupported
    );
    assert_eq!(
        rejection_of_unprotected(1, "{\"alg\":\"none\"}"),
        Code::Parse
    );
}

#[test]
fn each_signature_is_checked_protected_header_first_then_unprotected_header_before_the_next_signature()
 {
    let wrong_typ = es256().set("typ", "\"JWT\"");
    let envelope = envelope_text(
        CLAIMS,
        &[sig(&wrong_typ).with_header("{\"x5c\":[]}"), sig(&ml_dsa())],
    );
    assert_eq!(rejection(&envelope), Code::Typ);
    let envelope = envelope_text(
        CLAIMS,
        &[
            sig(&es256()).with_header("{\"x5c\":[]}"),
            sig(&ml_dsa().set("typ", "\"JWT\"")),
        ],
    );
    assert_eq!(rejection(&envelope), Code::HeaderForbidden);
}

#[test]
fn step_1_still_runs_over_every_signature_before_any_unprotected_header_is_judged() {
    let text = format!(
        "{{\"payload\":\"{}\",\"signatures\":[{{\"protected\":\"{}\",\"header\":{{\"x5c\":[]}},\
         \"signature\":\"AA\"}},{{\"protected\":\"A+A\",\"signature\":\"AA\"}}]}}",
        b64(CLAIMS.as_bytes()),
        b64(es256().json().as_bytes())
    );
    assert_eq!(rejection(&text), Code::Parse);
}

#[test]
fn receipts_stays_unvalidated_in_content_at_indexes_above_0() {
    let envelope = parse(&envelope_text(
        CLAIMS,
        &[
            sig(&es256()),
            sig(&ml_dsa()).with_header("{\"receipts\":{}}"),
        ],
    ));
    assert!(envelope.is_ok(), "{envelope:?}");
}

#[test]
fn step_1_reports_disclosures_in_a_later_header_before_any_header_error() {
    let text = format!(
        "{{\"payload\":\"{}\",\"signatures\":[{{\"protected\":\"{}\",\"header\":{{\"x5c\":[]}},\
         \"signature\":\"AA\"}},{{\"protected\":\"{}\",\"header\":{{\"disclosures\":[]}},\"signature\":\"AA\"}}]}}",
        b64(CLAIMS.as_bytes()),
        b64(es256().json().as_bytes()),
        b64(ml_dsa().json().as_bytes())
    );
    assert_eq!(rejection(&text), Code::Parse);
}

fn with_top_level(member: &str) -> String {
    let text = valid_text();
    let body = text.strip_suffix('}').expect("an object");
    format!("{body},{member}}}")
}

#[test]
fn a_flattened_member_beside_signatures_is_e_parse_whatever_it_holds_and_wherever_it_is() {
    let protected = b64(es256().json().as_bytes());
    for member in [
        format!("\"protected\":\"{protected}\""),
        "\"protected\":1".to_owned(),
        "\"protected\":null".to_owned(),
        "\"header\":{}".to_owned(),
        "\"header\":{\"kb_jwt\":\"k\",\"disclosures\":[\"d\"]}".to_owned(),
        "\"header\":[]".to_owned(),
        "\"header\":null".to_owned(),
        "\"signature\":\"AA\"".to_owned(),
        "\"signature\":7".to_owned(),
    ] {
        assert_eq!(rejection(&with_top_level(&member)), Code::Parse, "{member}");
        let first = valid_text().replacen('{', &format!("{{{member},"), 1);
        assert_eq!(rejection(&first), Code::Parse, "{member} first");
    }
    let all = with_top_level(&format!(
        "\"protected\":\"{protected}\",\"header\":{{}},\"signature\":\"AA\""
    ));
    assert_eq!(rejection(&all), Code::Parse);
}

#[test]
fn a_flattened_member_is_reported_at_step_1_before_any_header_error() {
    let text = envelope_text(CLAIMS, &[sig(&es256().set("alg", "\"ES384\""))]);
    assert_eq!(
        rejection_of_header(&es256().set("alg", "\"ES384\"")),
        Code::AlgNotAllowed
    );
    let body = text.strip_suffix('}').expect("an object");
    assert_eq!(rejection(&format!("{body},\"header\":{{}}}}")), Code::Parse);
}

#[test]
fn other_members_at_the_top_level_and_in_a_signature_entry_are_still_ignored() {
    let text =
        with_top_level("\"unprotected\":{\"kb_jwt\":\"u\"},\"receipts\":[\"t\"],\"x-extra\":[1,2]");
    let envelope = parse(&text).expect("members the profile does not define are ignored");
    let unprotected = envelope.unprotected();
    assert_eq!(unprotected.kb_jwt(), None);
    assert_eq!(unprotected.disclosures(), None);
    assert_eq!(unprotected.receipts(), None);
    assert!(!envelope.kb_jwt_misplaced());
    assert_eq!(envelope.signatures().len(), 2);

    let entries = parse(&envelope_text(
        CLAIMS,
        &[
            sig(&es256()).with_member("\"receipts\":[\"e\"],\"unprotected\":{\"kb_jwt\":\"u\"}"),
            sig(&ml_dsa()).with_member("\"x-extra\":null,\"receipts\":{}"),
        ],
    ))
    .expect("members the profile does not define are ignored");
    assert_eq!(entries.unprotected().receipts(), None);
    assert_eq!(entries.unprotected().kb_jwt(), None);
    assert!(!entries.kb_jwt_misplaced());
}

const EVERY_TYPE: [&str; 8] = ["\"k\"", "1", "null", "[]", "{}", "true", "\"\"", "[\"k\"]"];

const PLACES: [Option<usize>; 4] = [None, Some(0), Some(1), Some(2)];

/// The envelope with `member` at the top level, or directly in signature entry `index` of three.
fn with_member_at(place: Option<usize>, member: &str) -> String {
    let Some(index) = place else {
        return with_top_level(member);
    };
    let signatures: Vec<Sig> = [es256(), ml_dsa(), es256()]
        .iter()
        .enumerate()
        .map(|(position, header)| {
            let entry = sig(header);
            if position == index {
                entry.with_member(member)
            } else {
                entry
            }
        })
        .collect();
    envelope_text(CLAIMS, &signatures)
}

#[test]
fn a_kb_jwt_at_the_top_level_or_in_a_signature_entry_is_recorded_whatever_its_type() {
    for value in EVERY_TYPE {
        for place in PLACES {
            let text = with_member_at(place, &format!("\"kb_jwt\":{value}"));
            let envelope =
                parse(&text).unwrap_or_else(|error| panic!("{value} {place:?}: {error:?}"));
            assert!(envelope.kb_jwt_misplaced(), "{value} {place:?}");
            assert_eq!(envelope.unprotected().kb_jwt(), None, "{value} {place:?}");
        }
    }
}

#[test]
fn a_misplaced_kb_jwt_is_recorded_beside_a_well_placed_one_and_leaves_it_readable() {
    for value in EVERY_TYPE {
        let member = format!("\"kb_jwt\":{value}");
        let mut signatures = three_with_header_at(0, "{\"kb_jwt\":\"k0\"}");
        signatures[1] = sig(&ml_dsa()).with_member(&member);
        let beside = parse(&envelope_text(CLAIMS, &signatures)).expect("a well-formed envelope");
        assert!(beside.kb_jwt_misplaced(), "{value}");
        assert_eq!(beside.unprotected().kb_jwt(), Some("k0"), "{value}");

        let top = with_top_level(&member).replacen(
            "\"signature\"",
            "\"header\":{\"kb_jwt\":\"k0\"},\"signature\"",
            1,
        );
        let top = parse(&top).expect("a well-formed envelope");
        assert!(top.kb_jwt_misplaced(), "{value}");
        assert_eq!(top.unprotected().kb_jwt(), Some("k0"), "{value}");
    }
}

#[test]
fn a_misplaced_kb_jwt_in_any_set_of_places_is_recorded() {
    const KB_JWT: &str = "\"kb_jwt\":\"k\"";
    let places = [
        "top level",
        "entry 0",
        "entry 1",
        "entry 2",
        "header 1",
        "header 2",
    ];
    for set in 1_u32..(1 << places.len()) {
        let at = |bit: usize| set & (1 << bit) != 0;
        let signatures: Vec<Sig> = [es256(), ml_dsa(), es256()]
            .iter()
            .enumerate()
            .map(|(index, protected)| {
                let mut entry = sig(protected);
                if at(1 + index) {
                    entry = entry.with_member(KB_JWT);
                }
                if index > 0 && at(3 + index) {
                    entry = entry.with_header(&format!("{{{KB_JWT}}}"));
                }
                entry
            })
            .collect();
        let mut text = envelope_text(CLAIMS, &signatures);
        if at(0) {
            text = format!("{},{KB_JWT}}}", text.strip_suffix('}').expect("an object"));
        }
        let envelope = parse(&text).unwrap_or_else(|error| panic!("{set:#b}: {error:?}"));
        assert!(envelope.kb_jwt_misplaced(), "{set:#b}");
        assert_eq!(envelope.unprotected().kb_jwt(), None, "{set:#b}");
    }
}

#[test]
fn a_kb_jwt_in_a_protected_header_is_ignored() {
    for value in EVERY_TYPE {
        for index in [0, 1] {
            let mut protected = [es256(), ml_dsa()];
            protected[index] = protected[index].clone().set("kb_jwt", value);
            let envelope = parse(&envelope_text(
                CLAIMS,
                &[sig(&protected[0]), sig(&protected[1])],
            ))
            .unwrap_or_else(|error| panic!("{value} at {index}: {error:?}"));
            assert!(!envelope.kb_jwt_misplaced(), "{value} at {index}");
            assert_eq!(envelope.unprotected().kb_jwt(), None, "{value} at {index}");
        }
    }
    let envelope = parse(&envelope_text(
        CLAIMS,
        &[
            sig(&es256()).with_header("{\"kb_jwt\":\"k0\"}"),
            sig(&ml_dsa().set("kb_jwt", "\"p1\"")),
        ],
    ))
    .expect("a well-formed envelope");
    assert!(!envelope.kb_jwt_misplaced());
    assert_eq!(envelope.unprotected().kb_jwt(), Some("k0"));
}

#[test]
fn disclosures_at_the_top_level_or_in_a_signature_entry_are_e_parse_whatever_their_type() {
    for value in ["[\"d\"]", "[]", "7", "null", "\"x\"", "{}", "[1]", "true"] {
        for place in PLACES {
            let text = with_member_at(place, &format!("\"disclosures\":{value}"));
            assert_eq!(rejection(&text), Code::Parse, "{value} {place:?}");
        }
        let first = envelope_text(
            CLAIMS,
            &[sig(&es256())
                .with_header("{\"disclosures\":[\"d0\"],\"kb_jwt\":\"k0\"}")
                .with_member(&format!("\"disclosures\":{value}"))],
        );
        assert_eq!(rejection(&first), Code::Parse, "{value} beside a header");
    }
}

#[test]
fn step_1_reports_a_misplaced_disclosures_member_before_any_header_error() {
    let wrong = es256().set("alg", "\"ES384\"");
    let text = envelope_text(CLAIMS, &[sig(&wrong).with_header("{\"x5c\":[]}")]);
    assert_eq!(rejection(&text), Code::AlgNotAllowed);
    let body = text.strip_suffix('}').expect("an object");
    assert_eq!(
        rejection(&format!("{body},\"disclosures\":[]}}")),
        Code::Parse
    );
    let entry = envelope_text(
        CLAIMS,
        &[sig(&wrong)
            .with_header("{\"x5c\":[]}")
            .with_member("\"disclosures\":[]")],
    );
    assert_eq!(rejection(&entry), Code::Parse);
}

proptest! {
    #[test]
    fn parsing_arbitrary_bytes_never_panics(bytes in proptest::collection::vec(any::<u8>(), 0..2048)) {
        let _ = Envelope::parse(&bytes);
    }

    #[test]
    fn every_truncation_and_single_byte_corruption_of_a_valid_envelope_is_handled(
        cut in 0..=valid_text().len(),
        at in 0..valid_text().len(),
        byte in any::<u8>(),
    ) {
        let text = valid_text().into_bytes();
        let _ = Envelope::parse(&text[..cut]);
        let mut corrupted = text;
        corrupted[at] = byte;
        let _ = Envelope::parse(&corrupted);
    }
}
