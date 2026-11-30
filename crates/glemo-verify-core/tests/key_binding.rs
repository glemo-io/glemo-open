//! Step 9 of profile section 3.2, the key binding of a presentation (profile section 3.4, RFC 9901 section 7.3).
//!
//! Every receipt here is signed for real: the payload of an existing fixture is edited, canonicalized and signed again
//! with the public test keys of its issuer, so the trust bundle of the fixture verifies it. Every Key Binding JWT is
//! signed for real with a holder key derived from a public seed. The `sd_hash` that the tests expect is computed here,
//! from the text of the presentation, and not with the function under test.

mod common;

use common::bundle::{Signer, canonical};
use common::{b64, join, order_minus, rs};
use glemo_formats::Code;
use glemo_verify_core::key_binding::sd_hash;
use glemo_verify_core::sig::{Es256, PublicKey, SigError, SignatureBackend, thumbprint};
use glemo_verify_core::trust::TrustBundle;
use glemo_verify_core::{
    CheckStatus, Disclosure, Inputs, Report, Result3, VerifyOptions, verify_receipt,
};
use sha2::{Digest, Sha256};
use std::fs;
use std::path::PathBuf;

use serde_json::{Value, json};

const NOW: u64 = 1_793_534_520;
const SKEW: u64 = 300;
const AUD: &str = "https://bank.example";
const NONCE: &str = "n-4f1c9a0e7b3d5826c4a1e0f9d3b7a582";
const MAX_INT: u64 = (1 << 53) - 1;
const BASE: &str = "TV-R/R-001";
const KEY: &str = "key_binding";

fn input(name: &str) -> Vec<u8> {
    let dir = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../vectors");
    fs::read(dir.join(BASE).join("input").join(name)).expect("a vector file")
}

/// The decision receipt of vector R-001 with its trust bundle, the keys of its issuer and the keys of two holders.
struct Bed {
    bundle: TrustBundle,
    claims: Value,
    protected: [String; 2],
    disclosures: Vec<String>,
    issuer: [Signer; 2],
    holder: Signer,
    stranger: Signer,
}

/// A receipt payload with its two signatures, before the unprotected header is added.
struct Presentation {
    payload: String,
    protected: [String; 2],
    signature: [String; 2],
    disclosures: Vec<String>,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Binding {
    /// `cnf.jkt`, with the holder key in the `jwk` of the header of the Key Binding JWT.
    Thumbprint,
    /// `cnf.jwk` without `alg`, with no `jwk` in the header.
    Key,
}

impl Bed {
    fn new() -> Self {
        let pin: [u8; 32] =
            common::b64_decode(String::from_utf8(input("pin")).expect("text").trim())
                .try_into()
                .expect("a 32-byte pin");
        let bundle =
            TrustBundle::from_anchor(&input("trust.json"), &pin).expect("the pinned bundle");
        let receipt: Value = serde_json::from_slice(&input("receipt.json")).expect("a receipt");
        let claims: Value = serde_json::from_slice(&common::b64_decode(
            receipt["payload"].as_str().expect("payload"),
        ))
        .expect("claims");
        let text = |index: usize| {
            receipt["signatures"][index]["protected"]
                .as_str()
                .expect("protected")
                .to_owned()
        };
        let disclosures = receipt["signatures"][0]["header"]["disclosures"]
            .as_array()
            .expect("disclosures")
            .iter()
            .map(|text| text.as_str().expect("text").to_owned())
            .collect();
        Self {
            bundle,
            claims,
            protected: [text(0), text(1)],
            disclosures,
            issuer: [
                Signer::es256("issuer/es256"),
                Signer::ml_dsa("issuer/ml-dsa-65"),
            ],
            holder: Signer::es256("holder/key-binding"),
            stranger: Signer::es256("holder/stranger"),
        }
    }

    fn holder_jwk_without_alg(&self) -> Value {
        let mut jwk = self.holder.jwk.clone();
        jwk.as_object_mut().expect("an object").remove("alg");
        jwk
    }

    fn cnf(&self, binding: Binding) -> Value {
        match binding {
            Binding::Thumbprint => json!({"jkt": self.holder.kid}),
            Binding::Key => json!({"jwk": self.holder_jwk_without_alg()}),
        }
    }

    /// The receipt that has `edit` applied to its claims, signed again by the issuer.
    fn sign(&self, edit: impl FnOnce(&mut Value)) -> Presentation {
        let mut claims = self.claims.clone();
        edit(&mut claims);
        let payload = b64(&canonical(&claims));
        let signature = |index: usize| {
            let input = format!("{}.{payload}", self.protected[index]);
            b64(&self.issuer[index].sign(input.as_bytes()))
        };
        Presentation {
            signature: [signature(0), signature(1)],
            payload,
            protected: self.protected.clone(),
            disclosures: self.disclosures.clone(),
        }
    }

    fn bound(&self, binding: Binding) -> Presentation {
        self.sign(|claims| claims["cnf"] = self.cnf(binding))
    }

    fn unbound(&self) -> Presentation {
        self.sign(|claims| {
            claims.as_object_mut().expect("an object").remove("cnf");
        })
    }

    fn options(&self) -> VerifyOptions {
        let mut options = VerifyOptions::new(NOW);
        options.expected_aud = Some(AUD.to_owned());
        options.expected_nonce = Some(NONCE.to_owned());
        options
    }

    fn header_jwk(&self) -> Value {
        self.holder.jwk.clone()
    }

    /// The Key Binding JWT of `presentation` that a holder with `signer` makes: header `jwk` as given, every claim
    /// right, `sd_hash` over all the disclosures of the presentation.
    fn token<'a>(
        &self,
        presentation: &Presentation,
        signer: &'a Signer,
        header_jwk: Option<Value>,
    ) -> Token<'a> {
        let mut header = json!({"alg": "ES256", "typ": "kb+jwt"});
        if let Some(jwk) = header_jwk {
            header["jwk"] = jwk;
        }
        Token {
            header,
            claims: json!({
                "iat": NOW,
                "aud": AUD,
                "nonce": NONCE,
                "sd_hash": presentation.hash(&presentation.disclosure_texts()),
            }),
            signer,
            shape: Shape::Low,
        }
    }

    fn run(
        &self,
        receipt: &[u8],
        apart: Option<&str>,
        supplied: &[Disclosure],
        options: &VerifyOptions,
    ) -> Report {
        let mut inputs = Inputs::new(&self.bundle);
        inputs.kb_jwt = apart;
        if !supplied.is_empty() {
            inputs.disclosures = Some(supplied);
        }
        verify_receipt(receipt, &inputs, options)
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Shape {
    /// `r || s` with a low `s`.
    Low,
    /// The valid signature `(r, n - s)`.
    High,
    /// One bit of `s` changed.
    Flipped,
    /// The first `n` bytes of a signature.
    Truncated(usize),
    /// Sixty-four zero bytes.
    Zeros,
    /// A signature with `n` bytes: the signature, then zeros.
    Padded(usize),
}

struct Token<'a> {
    header: Value,
    claims: Value,
    signer: &'a Signer,
    shape: Shape,
}

impl<'a> Token<'a> {
    fn claim(mut self, name: &str, value: impl Into<Value>) -> Self {
        self.claims[name] = value.into();
        self
    }

    fn without(mut self, name: &str) -> Self {
        self.claims.as_object_mut().expect("an object").remove(name);
        self
    }

    fn header(mut self, name: &str, value: impl Into<Value>) -> Self {
        self.header[name] = value.into();
        self
    }

    fn shape(mut self, shape: Shape) -> Self {
        self.shape = shape;
        self
    }

    fn sd_hash(self, text: &str) -> Self {
        self.claim("sd_hash", text)
    }

    fn signed_by(mut self, signer: &'a Signer) -> Self {
        self.signer = signer;
        self
    }

    fn compact(&self) -> String {
        let header = b64(&serde_json::to_vec(&self.header).expect("JSON"));
        let claims = b64(&serde_json::to_vec(&self.claims).expect("JSON"));
        let input = format!("{header}.{claims}");
        let signature = self.signer.sign(input.as_bytes());
        let (r, s) = rs(&signature);
        let signature = match self.shape {
            Shape::Low => signature,
            Shape::High => join(&r, &order_minus(&s)),
            Shape::Flipped => {
                let mut flipped = s;
                flipped[31] ^= 1;
                join(&r, &flipped)
            }
            Shape::Truncated(length) => signature[..length].to_vec(),
            Shape::Zeros => vec![0; 64],
            Shape::Padded(length) => {
                let mut padded = signature;
                padded.resize(length, 0);
                padded
            }
        };
        format!("{input}.{}", b64(&signature))
    }
}

impl Presentation {
    fn disclosure_texts(&self) -> Vec<&str> {
        self.disclosures.iter().map(String::as_str).collect()
    }

    /// The `sd_hash` of the compact form built with signature `index` and `disclosures`, written out here from RFC
    /// 9901 section 4.3.1 and section 8.1.
    fn hash_with(&self, index: usize, disclosures: &[&str]) -> String {
        let mut text = format!(
            "{}.{}.{}~",
            self.protected[index], self.payload, self.signature[index]
        );
        for disclosure in disclosures {
            text.push_str(disclosure);
            text.push('~');
        }
        b64(&Sha256::digest(text.as_bytes()))
    }

    fn hash(&self, disclosures: &[&str]) -> String {
        self.hash_with(0, disclosures)
    }

    /// The JWS General object, with `signatures[0].header` holding `disclosures` and, if given, `kb_jwt`.
    fn receipt(&self, disclosures: &[String], kb_jwt: Option<&str>) -> Vec<u8> {
        let mut header = serde_json::Map::new();
        if !disclosures.is_empty() {
            header.insert("disclosures".into(), json!(disclosures));
        }
        if let Some(kb_jwt) = kb_jwt {
            header.insert("kb_jwt".into(), json!(kb_jwt));
        }
        let mut first = json!({"protected": self.protected[0], "signature": self.signature[0]});
        if !header.is_empty() {
            first["header"] = Value::Object(header);
        }
        let second = json!({"protected": self.protected[1], "signature": self.signature[1]});
        serde_json::to_vec(&json!({"payload": self.payload, "signatures": [first, second]}))
            .expect("JSON")
    }

    /// The receipt with every disclosure and `kb_jwt` in the header.
    fn presented(&self, kb_jwt: &str) -> Vec<u8> {
        self.receipt(&self.disclosures, Some(kb_jwt))
    }
}

fn failing(report: &Report) -> Vec<(&str, Code)> {
    report
        .checks
        .iter()
        .filter(|check| check.status == CheckStatus::Fail)
        .map(|check| (check.id.as_str(), check.code.expect("a failure has a code")))
        .collect()
}

fn check<'r>(report: &'r Report, id: &str) -> &'r glemo_verify_core::Check {
    report
        .checks
        .iter()
        .find(|check| check.id == id)
        .unwrap_or_else(|| panic!("a {id} check in {:?}", report.checks))
}

#[track_caller]
fn accepted(report: &Report) {
    assert_eq!(report.result, Result3::Valid, "{:?}", report.checks);
    assert_eq!(report.exit_code(), 0);
    assert!(failing(report).is_empty());
    let binding = check(report, KEY);
    assert_eq!(binding.status, CheckStatus::Pass, "{}", binding.detail);
    assert_eq!(binding.code, None);
    assert_eq!(
        report.warnings(),
        [Code::StatusUnknown, Code::InclusionUnknown]
    );
}

#[track_caller]
fn rejected(report: &Report, needle: &str) {
    assert_eq!(report.result, Result3::Invalid, "{:?}", report.checks);
    assert_eq!(report.exit_code(), 1);
    assert_eq!(report.code(), Some(Code::KbJwt));
    assert_eq!(failing(report), [(KEY, Code::KbJwt)], "{:?}", report.checks);
    let detail = &check(report, KEY).detail;
    assert!(detail.contains(needle), "{needle:?} is not in {detail:?}");
    assert!(report.claims.is_none() && report.asserted_by.is_none());
}

/// A Key Binding JWT from `token`, in the header of the receipt that `presentation` builds, verified with the options
/// of the bed.
fn present(bed: &Bed, presentation: &Presentation, token: &Token<'_>) -> Report {
    let receipt = presentation.presented(&token.compact());
    bed.run(&receipt, None, &[], &bed.options())
}

fn bound_report<'a>(
    bed: &'a Bed,
    binding: Binding,
    edit: impl FnOnce(Token<'a>) -> Token<'a>,
) -> Report {
    let presentation = bed.bound(binding);
    let header_jwk = (binding == Binding::Thumbprint).then(|| bed.header_jwk());
    let token = edit(bed.token(&presentation, &bed.holder, header_jwk));
    present(bed, &presentation, &token)
}

fn with_key<'a>(bed: &'a Bed, edit: impl FnOnce(Token<'a>) -> Token<'a>) -> Report {
    bound_report(bed, Binding::Key, edit)
}

fn with_thumbprint<'a>(bed: &'a Bed, edit: impl FnOnce(Token<'a>) -> Token<'a>) -> Report {
    bound_report(bed, Binding::Thumbprint, edit)
}

#[test]
fn the_base_receipt_has_no_cnf_and_carries_four_disclosures() {
    let bed = Bed::new();
    assert!(bed.claims.get("cnf").is_none());
    assert_eq!(bed.disclosures.len(), 4);
}

#[test]
fn accepts_a_key_binding_jwt_with_cnf_jkt_and_the_holder_key_in_the_header() {
    let bed = Bed::new();
    let report = with_thumbprint(&bed, |token| token);
    accepted(&report);
    assert!(report.claims.is_some());
    assert!(report.asserted_by.is_some());
}

#[test]
fn accepts_a_key_binding_jwt_with_cnf_jwk_and_no_alg_in_the_key() {
    let bed = Bed::new();
    accepted(&with_key(&bed, |token| token));
}

#[test]
fn accepts_cnf_jwk_with_alg_and_a_header_jwk_that_is_the_same_key() {
    let bed = Bed::new();
    let presentation = bed.sign(|claims| claims["cnf"] = json!({"jwk": bed.header_jwk()}));
    for header_jwk in [bed.holder.jwk.clone(), bed.holder_jwk_without_alg(), {
        let mut jwk = bed.holder.jwk.clone();
        jwk["kid"] = "a label that is not the thumbprint".into();
        jwk
    }] {
        let token = bed.token(&presentation, &bed.holder, Some(header_jwk));
        accepted(&present(&bed, &presentation, &token));
    }
}

#[test]
fn accepts_the_key_binding_jwt_in_the_header_or_apart_or_both_when_identical() {
    let bed = Bed::new();
    let presentation = bed.bound(Binding::Key);
    let compact = bed.token(&presentation, &bed.holder, None).compact();
    let options = bed.options();
    let in_header = presentation.presented(&compact);
    let plain = presentation.receipt(&presentation.disclosures, None);
    accepted(&bed.run(&in_header, None, &[], &options));
    accepted(&bed.run(&plain, Some(&compact), &[], &options));
    accepted(&bed.run(&in_header, Some(&compact), &[], &options));
}

#[test]
fn accepts_a_presentation_with_no_disclosure_and_one_with_a_subset() {
    let bed = Bed::new();
    let presentation = bed.bound(Binding::Key);
    let options = bed.options();
    for shown in [
        vec![],
        bed.disclosures[..2].to_vec(),
        bed.disclosures[3..].to_vec(),
    ] {
        let texts: Vec<&str> = shown.iter().map(String::as_str).collect();
        let token = bed
            .token(&presentation, &bed.holder, None)
            .sd_hash(&presentation.hash(&texts));
        let receipt = presentation.receipt(&shown, Some(&token.compact()));
        accepted(&bed.run(&receipt, None, &[], &options));
    }
}

#[test]
fn a_subset_of_the_disclosures_is_not_covered_by_the_hash_of_all_of_them() {
    let bed = Bed::new();
    let presentation = bed.bound(Binding::Key);
    let token = bed.token(&presentation, &bed.holder, None);
    let shown = presentation.disclosures[..2].to_vec();
    let receipt = presentation.receipt(&shown, Some(&token.compact()));
    rejected(&bed.run(&receipt, None, &[], &bed.options()), "sd_hash");
}

#[test]
fn accepts_a_high_s_signature_of_the_key_binding_jwt() {
    let bed = Bed::new();
    accepted(&with_key(&bed, |token| token.shape(Shape::High)));
    accepted(&with_thumbprint(&bed, |token| token.shape(Shape::High)));
}

#[test]
fn the_issuer_path_still_rejects_the_high_s_that_the_key_binding_path_accepts() {
    let bed = Bed::new();
    let key = PublicKey::from_holder_jwk(&common::to_value(&bed.holder.jwk)).expect("a key");
    let message = b"the signing input";
    let signature = bed.holder.sign(message);
    let (r, s) = rs(&signature);
    let high = join(&r, &order_minus(&s));
    assert_eq!(Es256.verify(&key, message, &signature), Ok(()));
    assert_eq!(Es256.verify(&key, message, &high), Err(SigError::HighS));
    assert_eq!(
        Es256.verify_allowing_high_s(&key, message, &signature),
        Ok(())
    );
    assert_eq!(Es256.verify_allowing_high_s(&key, message, &high), Ok(()));
    let mut flipped = high.clone();
    flipped[63] ^= 1;
    assert_eq!(
        Es256.verify_allowing_high_s(&key, message, &flipped),
        Err(SigError::Invalid)
    );
    assert_eq!(
        Es256.verify_allowing_high_s(&key, b"another input", &high),
        Err(SigError::Invalid)
    );
    assert_eq!(
        Es256.verify_allowing_high_s(&key, message, &high[..63]),
        Err(SigError::Invalid)
    );
    assert_eq!(
        Es256.verify_allowing_high_s(&key, message, &[0u8; 64]),
        Err(SigError::Invalid)
    );
}

#[test]
fn a_high_s_receipt_signature_is_still_rejected_by_step_6() {
    let bed = Bed::new();
    let presentation = bed.bound(Binding::Key);
    let (r, s) = rs(&common::b64_decode(&presentation.signature[0]));
    let text = String::from_utf8(presentation.receipt(&presentation.disclosures, None))
        .expect("text")
        .replace(
            &presentation.signature[0],
            &b64(&join(&r, &order_minus(&s))),
        );
    let report = bed.run(text.as_bytes(), None, &[], &bed.options());
    assert_eq!(report.code(), Some(Code::SigHighS));
}

#[test]
fn another_holder_key_gives_e_kb_jwt() {
    let bed = Bed::new();
    let signed_by_a_stranger = with_key(&bed, |token| token.signed_by(&bed.stranger));
    rejected(&signed_by_a_stranger, "signature");

    let presentation = bed.bound(Binding::Key);
    let token = bed
        .token(&presentation, &bed.stranger, Some(bed.stranger.jwk.clone()))
        .signed_by(&bed.stranger);
    rejected(
        &present(&bed, &presentation, &token),
        "not the key of cnf.jwk",
    );
}

#[test]
fn a_header_jwk_whose_thumbprint_is_not_cnf_jkt_gives_e_kb_jwt() {
    let bed = Bed::new();
    let presentation = bed.bound(Binding::Thumbprint);
    let token = bed
        .token(&presentation, &bed.stranger, Some(bed.stranger.jwk.clone()))
        .signed_by(&bed.stranger);
    rejected(&present(&bed, &presentation, &token), "thumbprint");
}

#[test]
fn cnf_jkt_without_a_jwk_in_the_header_gives_e_kb_jwt() {
    let bed = Bed::new();
    let presentation = bed.bound(Binding::Thumbprint);
    let token = bed.token(&presentation, &bed.holder, None);
    rejected(&present(&bed, &presentation, &token), "has no jwk");
}

#[test]
fn a_header_jwk_that_is_not_cnf_jwk_gives_e_kb_jwt_even_when_it_signed() {
    let bed = Bed::new();
    let presentation = bed.bound(Binding::Key);
    let token = bed
        .token(&presentation, &bed.stranger, Some(bed.stranger.jwk.clone()))
        .signed_by(&bed.stranger);
    rejected(
        &present(&bed, &presentation, &token),
        "not the key of cnf.jwk",
    );
}

#[test]
fn a_holder_key_that_is_not_a_public_p_256_key_gives_e_kb_jwt() {
    let bed = Bed::new();
    let mut private = bed.holder.jwk.clone();
    private["d"] = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA".into();
    let mut other_curve = bed.holder.jwk.clone();
    other_curve["crv"] = "P-384".into();
    let mut other_alg = bed.holder.jwk.clone();
    other_alg["alg"] = "ES384".into();
    let mut encryption = bed.holder.jwk.clone();
    encryption["use"] = "enc".into();
    let mut verify_missing = bed.holder.jwk.clone();
    verify_missing["key_ops"] = json!(["sign"]);
    let mut off_curve = bed.holder.jwk.clone();
    off_curve["y"] = bed.holder.jwk["x"].clone();
    let okp = json!({"kty": "OKP", "crv": "Ed25519", "x": bed.holder.jwk["x"]});
    let mut short = bed.holder.jwk.clone();
    short["x"] = "AAAA".into();
    let mut missing = bed.holder.jwk.clone();
    missing.as_object_mut().expect("an object").remove("y");
    for (name, jwk) in [
        ("a private key", private),
        ("another curve", other_curve),
        ("another alg", other_alg),
        ("use enc", encryption),
        ("key_ops without verify", verify_missing),
        ("a point off the curve", off_curve),
        ("another key type", okp),
        ("a short coordinate", short),
        ("a missing coordinate", missing),
    ] {
        let in_header = {
            let presentation = bed.bound(Binding::Thumbprint);
            let token = bed.token(&presentation, &bed.holder, Some(jwk.clone()));
            present(&bed, &presentation, &token)
        };
        assert_eq!(in_header.code(), Some(Code::KbJwt), "{name} in the header");
        assert_eq!(failing(&in_header), [(KEY, Code::KbJwt)], "{name}");
        assert!(
            check(&in_header, KEY).detail.contains("holder key"),
            "{name}"
        );
        let in_cnf = {
            let presentation = bed.sign(|claims| claims["cnf"] = json!({"jwk": jwk}));
            let token = bed.token(&presentation, &bed.holder, None);
            present(&bed, &presentation, &token)
        };
        assert_eq!(in_cnf.code(), Some(Code::KbJwt), "{name} in cnf");
        assert_eq!(failing(&in_cnf), [(KEY, Code::KbJwt)], "{name}");
        assert!(check(&in_cnf, KEY).detail.contains("holder key"), "{name}");
    }
}

#[test]
fn the_holder_key_reader_does_not_loosen_the_key_reader_of_trust_bundles() {
    let bed = Bed::new();
    let without_alg = common::to_value(&bed.holder_jwk_without_alg());
    assert!(PublicKey::from_holder_jwk(&without_alg).is_ok());
    assert_eq!(
        PublicKey::from_jwk(&without_alg).map(|_| ()),
        Err(SigError::KeyMalformed)
    );
    let with_alg = common::to_value(&bed.holder.jwk);
    let holder = PublicKey::from_holder_jwk(&with_alg).expect("a holder key");
    let strict = PublicKey::from_jwk(&with_alg).expect("a key");
    assert_eq!(thumbprint(&holder), thumbprint(&strict));
    assert_eq!(b64(&thumbprint(&holder)), bed.holder.kid);
}

#[test]
fn the_holder_key_reader_names_why_a_key_is_refused() {
    let bed = Bed::new();
    let edit = |name: &str, value: Value| {
        let mut jwk = bed.holder.jwk.clone();
        jwk[name] = value;
        common::to_value(&jwk)
    };
    let refused = |jwk| PublicKey::from_holder_jwk(&jwk).map(|_| ());
    assert_eq!(refused(edit("d", "AAAA".into())), Err(SigError::KeyPrivate));
    assert_eq!(
        refused(edit("crv", "P-384".into())),
        Err(SigError::KeyUnsupported)
    );
    assert_eq!(
        refused(edit("kty", "OKP".into())),
        Err(SigError::KeyUnsupported)
    );
    assert_eq!(
        refused(edit("alg", "ES384".into())),
        Err(SigError::AlgMismatch)
    );
    assert_eq!(refused(edit("alg", 5.into())), Err(SigError::KeyMalformed));
    assert_eq!(refused(edit("use", "enc".into())), Err(SigError::KeyUse));
    assert_eq!(
        refused(edit("key_ops", json!(["sign"]))),
        Err(SigError::KeyUse)
    );
    assert_eq!(
        refused(edit("x", "AAAA".into())),
        Err(SigError::KeyMalformed)
    );
    assert_eq!(
        refused(common::to_value(&json!([1, 2]))),
        Err(SigError::KeyMalformed)
    );
    assert!(refused(edit("kid", "any label".into())).is_ok());
    assert!(refused(edit("use", "sig".into())).is_ok());
    assert!(refused(edit("key_ops", json!(["verify"]))).is_ok());
}

#[test]
fn another_aud_or_nonce_gives_e_kb_jwt() {
    let bed = Bed::new();
    for aud in [
        "https://other.example",
        "https://bank.example ",
        "HTTPS://BANK.EXAMPLE",
        "",
    ] {
        rejected(&with_key(&bed, |token| token.claim("aud", aud)), "audience");
    }
    for nonce in [
        "n-other",
        "n-4f1c9a0e7b3d5826c4a1e0f9d3b7a583",
        "",
        &NONCE.to_uppercase(),
        &format!("{NONCE} "),
    ] {
        rejected(
            &with_key(&bed, |token| token.claim("nonce", nonce)),
            "nonce",
        );
    }
}

#[test]
fn a_key_binding_jwt_without_an_expected_audience_or_nonce_gives_e_kb_jwt() {
    let bed = Bed::new();
    let presentation = bed.bound(Binding::Key);
    let compact = bed.token(&presentation, &bed.holder, None).compact();
    let receipt = presentation.presented(&compact);
    for (name, aud, nonce, needle) in [
        ("no audience", None, Some(NONCE), "no expected audience"),
        (
            "an empty audience",
            Some(""),
            Some(NONCE),
            "no expected audience",
        ),
        ("no nonce", Some(AUD), None, "no expected nonce"),
        ("an empty nonce", Some(AUD), Some(""), "no expected nonce"),
        ("neither", None, None, "no expected audience"),
    ] {
        let mut options = bed.options();
        options.expected_aud = aud.map(str::to_owned);
        options.expected_nonce = nonce.map(str::to_owned);
        let report = bed.run(&receipt, None, &[], &options);
        assert_eq!(report.result, Result3::Invalid, "{name}");
        rejected(&report, needle);
    }
    let mut options = bed.options();
    options.expected_aud = Some(AUD.to_owned());
    options.expected_nonce = Some(NONCE.to_owned());
    accepted(&bed.run(&receipt, None, &[], &options));
}

#[test]
fn an_empty_aud_or_nonce_in_the_token_does_not_match_an_empty_expected_value() {
    let bed = Bed::new();
    let presentation = bed.bound(Binding::Key);
    let empty_aud = bed
        .token(&presentation, &bed.holder, None)
        .claim("aud", "")
        .compact();
    let mut options = bed.options();
    options.expected_aud = Some(String::new());
    let report = bed.run(&presentation.presented(&empty_aud), None, &[], &options);
    rejected(&report, "no expected audience");
    assert!(!check(&report, KEY).detail.contains("is not the expected"));

    let empty_nonce = bed
        .token(&presentation, &bed.holder, None)
        .claim("nonce", "")
        .compact();
    let mut options = bed.options();
    options.expected_nonce = Some(String::new());
    let report = bed.run(&presentation.presented(&empty_nonce), None, &[], &options);
    rejected(&report, "no expected nonce");
    assert!(!check(&report, KEY).detail.contains("is not the expected"));

    let mut options = bed.options();
    options.expected_aud = Some(String::new());
    options.expected_nonce = Some(String::new());
    let both = bed
        .token(&presentation, &bed.holder, None)
        .claim("aud", "")
        .claim("nonce", "")
        .compact();
    rejected(
        &bed.run(&presentation.presented(&both), None, &[], &options),
        "no expected audience",
    );
}

#[test]
fn an_iat_one_second_past_the_skew_gives_e_kb_jwt_in_both_directions_and_the_skew_is_accepted() {
    let bed = Bed::new();
    for iat in [NOW - SKEW, NOW - SKEW + 1, NOW, NOW + SKEW - 1, NOW + SKEW] {
        accepted(&with_key(&bed, |token| token.claim("iat", iat)));
    }
    for iat in [
        NOW - SKEW - 1,
        NOW + SKEW + 1,
        0,
        NOW - 100_000,
        NOW + 100_000,
    ] {
        rejected(&with_key(&bed, |token| token.claim("iat", iat)), "iat");
    }
}

#[test]
fn the_skew_of_the_options_decides_the_window_of_iat() {
    let bed = Bed::new();
    let presentation = bed.bound(Binding::Key);
    for (skew, iat, valid) in [
        (0, NOW, true),
        (0, NOW + 1, false),
        (0, NOW - 1, false),
        (10, NOW + 10, true),
        (10, NOW - 10, true),
        (10, NOW + 11, false),
        (10, NOW - 11, false),
    ] {
        let token = bed
            .token(&presentation, &bed.holder, None)
            .claim("iat", iat);
        let receipt = presentation.presented(&token.compact());
        let mut options = bed.options();
        options.max_skew = skew;
        let report = bed.run(&receipt, None, &[], &options);
        if valid {
            accepted(&report);
        } else {
            rejected(&report, "iat");
        }
    }
}

#[test]
fn exp_and_nbf_of_the_key_binding_jwt_are_respected_with_the_skew_of_the_receipt() {
    let bed = Bed::new();
    for exp in [NOW + 1, NOW, NOW - SKEW] {
        accepted(&with_key(&bed, |token| token.claim("exp", exp)));
    }
    for exp in [NOW - SKEW - 1, NOW - 1_000, 0] {
        rejected(&with_key(&bed, |token| token.claim("exp", exp)), "expired");
    }
    for nbf in [NOW - 1, NOW, NOW + SKEW, 0] {
        accepted(&with_key(&bed, |token| token.claim("nbf", nbf)));
    }
    for nbf in [NOW + SKEW + 1, NOW + 1_000] {
        rejected(
            &with_key(&bed, |token| token.claim("nbf", nbf)),
            "not yet valid",
        );
    }
}

#[test]
fn extreme_times_never_panic_and_never_pass() {
    let bed = Bed::new();
    for iat in [MAX_INT, 0] {
        rejected(&with_key(&bed, |token| token.claim("iat", iat)), "iat");
    }
    rejected(&with_key(&bed, |token| token.claim("exp", 0)), "expired");
    accepted(&with_key(&bed, |token| token.claim("exp", MAX_INT)));
    rejected(
        &with_key(&bed, |token| token.claim("nbf", MAX_INT)),
        "not yet valid",
    );

    let presentation = bed.bound(Binding::Key);
    let token = bed
        .token(&presentation, &bed.holder, None)
        .claim("iat", MAX_INT)
        .claim("exp", MAX_INT)
        .claim("nbf", MAX_INT);
    let receipt = presentation.presented(&token.compact());
    let mut options = bed.options();
    options.now = u64::MAX;
    options.historical = true;
    options.max_skew = u32::MAX;
    let report = bed.run(&receipt, None, &[], &options);
    assert_eq!(report.result, Result3::Invalid, "{:?}", report.checks);
    assert_eq!(failing(&report), [(KEY, Code::KbJwt)]);
    assert!(check(&report, KEY).detail.contains("iat"));
}

#[test]
fn an_sd_hash_over_other_disclosures_gives_e_kb_jwt() {
    let bed = Bed::new();
    let presentation = bed.bound(Binding::Key);
    let all: Vec<&str> = presentation.disclosure_texts();
    let mut reordered = all.clone();
    reordered.swap(0, 1);
    let mut reversed = all.clone();
    reversed.reverse();
    let mut with_extra = all.clone();
    with_extra.push("WyJzYWx0IiwgImV4dHJhIiwgMV0");
    let mut duplicated = all.clone();
    duplicated.push(all[0]);
    let without_last = &all[..3];
    let without_first = &all[1..];
    let mut without_tilde = format!(
        "{}.{}.{}",
        presentation.protected[0], presentation.payload, presentation.signature[0]
    );
    for disclosure in &all {
        without_tilde.push('~');
        without_tilde.push_str(disclosure);
    }
    let missing_trailing_tilde = b64(&Sha256::digest(without_tilde.as_bytes()));
    let jwt_only = presentation.hash(&[]);
    let hashes = [
        ("reordered", presentation.hash(&reordered)),
        ("reversed", presentation.hash(&reversed)),
        ("one less", presentation.hash(without_last)),
        ("the first one less", presentation.hash(without_first)),
        ("one more", presentation.hash(&with_extra)),
        ("one repeated", presentation.hash(&duplicated)),
        ("no trailing tilde", missing_trailing_tilde),
        ("none", jwt_only),
        ("the second signature", presentation.hash_with(1, &all)),
        ("garbage", b64(&[7u8; 32])),
    ];
    for (name, hash) in hashes {
        let report = with_key(&bed, |token| token.sd_hash(&hash));
        assert_eq!(report.code(), Some(Code::KbJwt), "{name}");
        assert_eq!(failing(&report), [(KEY, Code::KbJwt)], "{name}");
        assert!(check(&report, KEY).detail.contains("sd_hash"), "{name}");
    }
    let exact = presentation.hash(&all);
    accepted(&with_key(&bed, |token| token.sd_hash(&exact)));
}

#[test]
fn the_digest_is_over_the_first_signature_and_the_second_one_does_not_count() {
    let bed = Bed::new();
    let presentation = bed.bound(Binding::Key);
    assert_ne!(
        presentation.hash_with(0, &presentation.disclosure_texts()),
        presentation.hash_with(1, &presentation.disclosure_texts())
    );
    let token = bed
        .token(&presentation, &bed.holder, None)
        .sd_hash(&presentation.hash_with(1, &presentation.disclosure_texts()));
    rejected(&present(&bed, &presentation, &token), "sd_hash");
}

#[test]
fn the_digest_function_matches_the_text_of_the_presentation() {
    let bed = Bed::new();
    let presentation = bed.bound(Binding::Key);
    let all = presentation.disclosure_texts();
    for (index, shown) in [
        (0, all.clone()),
        (1, all.clone()),
        (0, vec![]),
        (0, all[..1].to_vec()),
    ] {
        let expected = presentation.hash_with(index, &shown);
        let computed = sd_hash(
            &presentation.protected[index],
            &presentation.payload,
            &presentation.signature[index],
            &shown,
        );
        assert_eq!(
            b64(&computed),
            expected,
            "signature {index}, {} disclosures",
            shown.len()
        );
    }
}

#[test]
fn a_key_binding_jwt_replayed_on_another_receipt_of_the_same_holder_gives_e_kb_jwt() {
    let bed = Bed::new();
    let first = bed.bound(Binding::Key);
    let token = bed.token(&first, &bed.holder, None).compact();
    let second = bed.sign(|claims| {
        claims["cnf"] = bed.cnf(Binding::Key);
        claims["exp"] = (claims["exp"].as_u64().expect("exp") + 1).into();
    });
    assert_ne!(first.payload, second.payload);
    accepted(&bed.run(&first.presented(&token), None, &[], &bed.options()));
    let report = bed.run(&second.presented(&token), None, &[], &bed.options());
    rejected(&report, "sd_hash");
}

#[test]
fn a_signature_that_is_altered_or_has_the_wrong_length_gives_e_kb_jwt() {
    let bed = Bed::new();
    rejected(
        &with_key(&bed, |token| token.shape(Shape::Flipped)),
        "signature",
    );
    rejected(
        &with_key(&bed, |token| token.shape(Shape::Zeros)),
        "signature",
    );
    rejected(
        &with_thumbprint(&bed, |token| token.shape(Shape::Flipped)),
        "signature",
    );
    for (name, shape) in [
        ("63 bytes", Shape::Truncated(63)),
        ("32 bytes", Shape::Truncated(32)),
        ("1 byte", Shape::Truncated(1)),
        ("65 bytes", Shape::Padded(65)),
        ("96 bytes", Shape::Padded(96)),
    ] {
        let report = with_key(&bed, |token| token.shape(shape));
        assert_eq!(report.code(), Some(Code::KbJwt), "{name}");
        assert_eq!(failing(&report), [(KEY, Code::KbJwt)], "{name}");
        assert!(
            check(&report, KEY).detail.contains("not well-formed"),
            "{name}"
        );
    }
}

#[test]
fn a_key_binding_jwt_that_does_not_parse_gives_e_kb_jwt_with_the_reason() {
    let bed = Bed::new();
    let presentation = bed.bound(Binding::Key);
    let make = || bed.token(&presentation, &bed.holder, None);
    let none = Token {
        header: json!({"alg": "none", "typ": "kb+jwt"}),
        ..make()
    };
    let cases = [
        ("garbage", "not a key binding jwt".to_owned()),
        ("empty", String::new()),
        ("two parts", "a.b".to_owned()),
        ("four parts", "a.b.c.d".to_owned()),
        ("typ", make().header("typ", "JWT").compact()),
        ("alg none", none.compact()),
        ("alg ES384", make().header("alg", "ES384").compact()),
        ("crit", make().header("crit", json!(["exp"])).compact()),
        ("no nonce", make().without("nonce").compact()),
        ("no sd_hash", make().without("sd_hash").compact()),
        ("a trailing tilde", format!("{}~", make().compact())),
    ];
    for (name, text) in cases {
        let receipt = presentation.presented(&text);
        let report = bed.run(&receipt, None, &[], &bed.options());
        assert_eq!(report.result, Result3::Invalid, "{name}");
        assert_eq!(failing(&report), [(KEY, Code::KbJwt)], "{name}");
        let detail = &check(&report, KEY).detail;
        assert!(detail.contains("not well-formed"), "{name}: {detail}");
    }
}

#[test]
fn a_key_binding_jwt_on_a_receipt_without_cnf_gives_e_kb_jwt() {
    let bed = Bed::new();
    let presentation = bed.unbound();
    let token = bed.token(&presentation, &bed.holder, Some(bed.header_jwk()));
    rejected(&present(&bed, &presentation, &token), "no cnf");

    let compact = token.compact();
    let plain = presentation.receipt(&presentation.disclosures, None);
    rejected(
        &bed.run(&plain, Some(&compact), &[], &bed.options()),
        "no cnf",
    );

    let mut audience = bed.options();
    audience.i_am_audience = true;
    let receipt = presentation.presented(&compact);
    rejected(&bed.run(&receipt, None, &[], &audience), "no cnf");
}

#[test]
fn the_key_binding_jwt_in_the_header_and_the_one_apart_must_be_identical() {
    let bed = Bed::new();
    let presentation = bed.bound(Binding::Key);
    let in_header = bed.token(&presentation, &bed.holder, None).compact();
    let apart = bed
        .token(&presentation, &bed.holder, None)
        .claim("nonce", "n-another")
        .compact();
    assert_ne!(in_header, apart);
    let report = bed.run(
        &presentation.presented(&in_header),
        Some(&apart),
        &[],
        &bed.options(),
    );
    rejected(&report, "not the same");
    let report = bed.run(
        &presentation.presented(&apart),
        Some(&in_header),
        &[],
        &bed.options(),
    );
    rejected(&report, "not the same");
    let mut options = bed.options();
    options.expected_nonce = Some("n-another".to_owned());
    let report = bed.run(
        &presentation.presented(&in_header),
        Some(&apart),
        &[],
        &options,
    );
    rejected(&report, "not the same");

    let high = bed
        .token(&presentation, &bed.holder, None)
        .shape(Shape::High)
        .compact();
    let report = bed.run(
        &presentation.presented(&in_header),
        Some(&high),
        &[],
        &bed.options(),
    );
    rejected(&report, "not the same");
}

#[test]
fn a_disclosure_given_apart_that_the_header_does_not_carry_gives_e_kb_jwt() {
    let bed = Bed::new();
    let presentation = bed.bound(Binding::Key);
    let carried = presentation.disclosures[..3].to_vec();
    let apart = [Disclosure::new(presentation.disclosures[3].clone())];
    let carried_texts: Vec<&str> = carried.iter().map(String::as_str).collect();
    let all_texts = presentation.disclosure_texts();

    for hash in [
        presentation.hash(&carried_texts),
        presentation.hash(&all_texts),
    ] {
        let token = bed.token(&presentation, &bed.holder, None).sd_hash(&hash);
        let receipt = presentation.receipt(&carried, Some(&token.compact()));
        let report = bed.run(&receipt, None, &apart, &bed.options());
        rejected(&report, "given apart");
        assert!(report.claims.is_none());
    }

    let without = presentation.receipt(&carried, None);
    let mut audience = bed.options();
    audience.i_am_audience = true;
    let report = bed.run(&without, None, &apart, &audience);
    assert_eq!(report.result, Result3::Valid, "{:?}", report.checks);
    assert_eq!(check(&report, KEY).status, CheckStatus::Skipped);
    assert_eq!(check(&report, "disclosures").status, CheckStatus::Pass);

    let repeated = [Disclosure::new(presentation.disclosures[0].clone())];
    let token = bed
        .token(&presentation, &bed.holder, None)
        .sd_hash(&presentation.hash(&carried_texts));
    let receipt = presentation.receipt(&carried, Some(&token.compact()));
    accepted(&bed.run(&receipt, None, &repeated, &bed.options()));
}

#[test]
fn i_am_audience_does_not_excuse_an_invalid_key_binding_jwt() {
    let bed = Bed::new();
    let mut options = bed.options();
    options.i_am_audience = true;
    let presentation = bed.bound(Binding::Key);
    let good = bed.token(&presentation, &bed.holder, None);
    accepted(&bed.run(
        &presentation.presented(&good.compact()),
        None,
        &[],
        &options,
    ));
    for token in [
        bed.token(&presentation, &bed.holder, None)
            .claim("nonce", "n-other"),
        bed.token(&presentation, &bed.holder, None)
            .claim("aud", "https://other.example"),
        bed.token(&presentation, &bed.holder, None)
            .signed_by(&bed.stranger),
        bed.token(&presentation, &bed.holder, None)
            .sd_hash(&b64(&[1u8; 32])),
        bed.token(&presentation, &bed.holder, None)
            .claim("iat", NOW + 1_000),
    ] {
        let report = bed.run(
            &presentation.presented(&token.compact()),
            None,
            &[],
            &options,
        );
        assert_eq!(report.result, Result3::Invalid);
        assert_eq!(report.exit_code(), 1);
        assert_eq!(failing(&report), [(KEY, Code::KbJwt)]);
    }
    let report = bed.run(&presentation.presented("garbage"), None, &[], &options);
    assert_eq!(report.result, Result3::Invalid);
    assert_eq!(report.code(), Some(Code::KbJwt));
}

#[test]
fn without_a_key_binding_jwt_the_three_earlier_outcomes_are_kept() {
    let bed = Bed::new();
    let options = bed.options();
    let bound = bed.bound(Binding::Key);
    let plain = bound.receipt(&bound.disclosures, None);
    let report = bed.run(&plain, None, &[], &options);
    assert_eq!(report.result, Result3::Invalid);
    assert_eq!(failing(&report), [(KEY, Code::KbRequired)]);
    assert_eq!(report.exit_code(), 1);

    let mut audience = bed.options();
    audience.i_am_audience = true;
    let report = bed.run(&plain, None, &[], &audience);
    assert_eq!(report.result, Result3::Valid);
    let binding = check(&report, KEY);
    assert_eq!(binding.status, CheckStatus::Skipped);
    assert_eq!(binding.code, None);

    let unbound = bed.unbound();
    let report = bed.run(
        &unbound.receipt(&unbound.disclosures, None),
        None,
        &[],
        &options,
    );
    assert_eq!(report.result, Result3::Valid);
    assert_eq!(check(&report, KEY).status, CheckStatus::Skipped);
    assert_eq!(check(&report, KEY).code, None);
}

/// The receipt of `presentation` with `later` as the unprotected header of its second signature.
fn with_header_of_the_second_signature(
    presentation: &Presentation,
    first: Option<&str>,
    later: Value,
) -> Vec<u8> {
    let mut receipt: Value =
        serde_json::from_slice(&presentation.receipt(&presentation.disclosures, first))
            .expect("JSON");
    receipt["signatures"][1]["header"] = later;
    serde_json::to_vec(&receipt).expect("JSON")
}

const LATER: &str = "other than the first";

#[test]
fn a_key_binding_jwt_in_the_header_of_a_later_signature_is_e_kb_jwt_without_cnf() {
    let bed = Bed::new();
    let presentation = bed.unbound();
    let stranger = bed
        .token(&presentation, &bed.stranger, Some(bed.stranger.jwk.clone()))
        .claim("nonce", "n-other")
        .compact();
    let bytes =
        with_header_of_the_second_signature(&presentation, None, json!({"kb_jwt": stranger}));
    rejected(&bed.run(&bytes, None, &[], &bed.options()), LATER);
    let plain = presentation.receipt(&presentation.disclosures, None);
    assert_eq!(
        bed.run(&plain, None, &[], &bed.options()).result,
        Result3::Valid
    );
}

#[test]
fn a_key_binding_jwt_in_the_header_of_a_later_signature_is_e_kb_jwt_with_i_am_audience() {
    let bed = Bed::new();
    let presentation = bed.bound(Binding::Key);
    let stranger = bed
        .token(&presentation, &bed.stranger, None)
        .claim("nonce", "n-other")
        .signed_by(&bed.stranger)
        .compact();
    let bytes =
        with_header_of_the_second_signature(&presentation, None, json!({"kb_jwt": stranger}));
    let mut audience = bed.options();
    audience.i_am_audience = true;
    rejected(&bed.run(&bytes, None, &[], &audience), LATER);
    rejected(&bed.run(&bytes, None, &[], &bed.options()), LATER);
}

#[test]
fn a_correct_key_binding_jwt_in_the_first_header_does_not_excuse_a_copy_in_a_later_one() {
    let bed = Bed::new();
    let presentation = bed.bound(Binding::Key);
    let good = bed.token(&presentation, &bed.holder, None).compact();
    let bytes =
        with_header_of_the_second_signature(&presentation, Some(&good), json!({"kb_jwt": good}));
    rejected(&bed.run(&bytes, None, &[], &bed.options()), LATER);
    let plain = with_header_of_the_second_signature(&presentation, None, json!({"kb_jwt": good}));
    rejected(&bed.run(&plain, Some(&good), &[], &bed.options()), LATER);
    let first_only = presentation.receipt(&presentation.disclosures, Some(&good));
    accepted(&bed.run(&first_only, None, &[], &bed.options()));
}

/// Where a member can sit in the receipt outside every unprotected header.
#[derive(Clone, Copy, Debug)]
enum Place {
    Top,
    Entry(usize),
}

const OUTSIDE: [Place; 3] = [Place::Top, Place::Entry(0), Place::Entry(1)];

/// The receipt of `presentation` with `name` set to `value` at `place`, beside whatever `first` puts in the header.
fn with_member_at(
    presentation: &Presentation,
    first: Option<&str>,
    place: Place,
    name: &str,
    value: Value,
) -> Vec<u8> {
    let mut receipt: Value =
        serde_json::from_slice(&presentation.receipt(&presentation.disclosures, first))
            .expect("JSON");
    match place {
        Place::Top => receipt[name] = value,
        Place::Entry(index) => receipt["signatures"][index][name] = value,
    }
    serde_json::to_vec(&receipt).expect("JSON")
}

const OUTSIDE_THE_FIRST: &str = "not in the unprotected header of the first signature";

#[test]
fn a_kb_jwt_at_the_top_level_or_in_a_signature_entry_is_e_kb_jwt_without_cnf() {
    let bed = Bed::new();
    let presentation = bed.unbound();
    let stranger = bed
        .token(&presentation, &bed.stranger, Some(bed.stranger.jwk.clone()))
        .claim("nonce", "n-other")
        .compact();
    for place in OUTSIDE {
        let bytes = with_member_at(&presentation, None, place, "kb_jwt", json!(stranger));
        rejected(
            &bed.run(&bytes, None, &[], &bed.options()),
            OUTSIDE_THE_FIRST,
        );
        let mut audience = bed.options();
        audience.i_am_audience = true;
        rejected(&bed.run(&bytes, None, &[], &audience), OUTSIDE_THE_FIRST);
    }
    let plain = presentation.receipt(&presentation.disclosures, None);
    assert_eq!(
        bed.run(&plain, None, &[], &bed.options()).result,
        Result3::Valid
    );
}

#[test]
fn a_kb_jwt_at_the_top_level_or_in_a_signature_entry_is_e_kb_jwt_with_cnf_and_i_am_audience() {
    let bed = Bed::new();
    let presentation = bed.bound(Binding::Key);
    let stranger = bed
        .token(&presentation, &bed.stranger, None)
        .claim("nonce", "n-other")
        .signed_by(&bed.stranger)
        .compact();
    let mut audience = bed.options();
    audience.i_am_audience = true;
    for place in OUTSIDE {
        let bytes = with_member_at(&presentation, None, place, "kb_jwt", json!(stranger));
        rejected(&bed.run(&bytes, None, &[], &audience), OUTSIDE_THE_FIRST);
        rejected(
            &bed.run(&bytes, None, &[], &bed.options()),
            OUTSIDE_THE_FIRST,
        );
    }
}

#[test]
fn a_correct_kb_jwt_in_the_first_header_does_not_excuse_a_stray_one_at_the_top_or_in_an_entry() {
    let bed = Bed::new();
    let presentation = bed.bound(Binding::Key);
    let good = bed.token(&presentation, &bed.holder, None).compact();
    let stranger = bed
        .token(&presentation, &bed.stranger, None)
        .claim("nonce", "n-other")
        .signed_by(&bed.stranger)
        .compact();
    for place in OUTSIDE {
        for stray in [&good, &stranger] {
            let bytes = with_member_at(&presentation, Some(&good), place, "kb_jwt", json!(stray));
            rejected(
                &bed.run(&bytes, None, &[], &bed.options()),
                OUTSIDE_THE_FIRST,
            );
            let apart = with_member_at(&presentation, None, place, "kb_jwt", json!(stray));
            rejected(
                &bed.run(&apart, Some(&good), &[], &bed.options()),
                OUTSIDE_THE_FIRST,
            );
        }
    }
    let first_only = presentation.receipt(&presentation.disclosures, Some(&good));
    accepted(&bed.run(&first_only, None, &[], &bed.options()));
}

#[test]
fn a_kb_jwt_member_outside_every_header_is_e_kb_jwt_whatever_its_type() {
    let bed = Bed::new();
    for (name, value) in [
        ("a number", json!(7)),
        ("null", Value::Null),
        ("an array", json!([])),
        ("an object", json!({})),
        ("a boolean", json!(false)),
        ("an empty string", json!("")),
    ] {
        for presentation in [bed.unbound(), bed.bound(Binding::Key)] {
            for place in OUTSIDE {
                let bytes = with_member_at(&presentation, None, place, "kb_jwt", value.clone());
                let mut audience = bed.options();
                audience.i_am_audience = true;
                let report = bed.run(&bytes, None, &[], &audience);
                assert_eq!(failing(&report), [(KEY, Code::KbJwt)], "{name} {place:?}");
                assert!(
                    check(&report, KEY).detail.contains(OUTSIDE_THE_FIRST),
                    "{name} {place:?}"
                );
            }
        }
    }
}

#[test]
fn disclosures_at_the_top_level_or_in_a_signature_entry_are_e_parse_at_step_1() {
    let bed = Bed::new();
    for presentation in [bed.unbound(), bed.bound(Binding::Key)] {
        for place in OUTSIDE {
            for value in [
                json!(presentation.disclosures),
                json!([]),
                json!(7),
                Value::Null,
            ] {
                let bytes = with_member_at(&presentation, None, place, "disclosures", value);
                let report = bed.run(&bytes, None, &[], &bed.options());
                assert_eq!(report.result, Result3::Invalid, "{place:?}");
                assert_eq!(failing(&report), [("envelope", Code::Parse)], "{place:?}");
                assert!(!report.checks.iter().any(|check| check.id == KEY));
            }
        }
    }
}

/// `presentation` with `kb_jwt` in the protected header at `index`, which the issuer signs again.
fn with_a_kb_jwt_in_the_protected_header(
    bed: &Bed,
    mut presentation: Presentation,
    index: usize,
    value: &str,
) -> Presentation {
    let mut header: Value =
        serde_json::from_slice(&common::b64_decode(&presentation.protected[index])).expect("JSON");
    header["kb_jwt"] = json!(value);
    let protected = b64(&serde_json::to_vec(&header).expect("JSON"));
    let input = format!("{protected}.{}", presentation.payload);
    presentation.signature[index] = b64(&bed.issuer[index].sign(input.as_bytes()));
    presentation.protected[index] = protected;
    presentation
}

#[test]
fn a_kb_jwt_member_of_a_protected_header_stays_ignored() {
    let bed = Bed::new();
    for index in [0, 1] {
        let unbound =
            with_a_kb_jwt_in_the_protected_header(&bed, bed.unbound(), index, "not-a-jwt");
        let bytes = unbound.receipt(&unbound.disclosures, None);
        let mut audience = bed.options();
        audience.i_am_audience = true;
        for options in [bed.options(), audience] {
            let report = bed.run(&bytes, None, &[], &options);
            assert_eq!(
                report.result,
                Result3::Valid,
                "{index}: {:?}",
                report.checks
            );
            assert_eq!(check(&report, KEY).status, CheckStatus::Skipped);
        }
    }
    let bound = with_a_kb_jwt_in_the_protected_header(&bed, bed.bound(Binding::Key), 1, "x.y.z");
    let good = bed.token(&bound, &bed.holder, None).compact();
    accepted(&bed.run(
        &bound.receipt(&bound.disclosures, Some(&good)),
        None,
        &[],
        &bed.options(),
    ));
}

#[test]
fn a_kb_jwt_member_of_a_later_header_is_e_kb_jwt_whatever_its_type() {
    let bed = Bed::new();
    for (name, value) in [
        ("a number", json!(7)),
        ("null", Value::Null),
        ("an array", json!([])),
        ("an object", json!({})),
        ("a boolean", json!(false)),
        ("an empty string", json!("")),
    ] {
        for presentation in [bed.unbound(), bed.bound(Binding::Key)] {
            let bytes =
                with_header_of_the_second_signature(&presentation, None, json!({"kb_jwt": value}));
            let mut audience = bed.options();
            audience.i_am_audience = true;
            let report = bed.run(&bytes, None, &[], &audience);
            assert_eq!(failing(&report), [(KEY, Code::KbJwt)], "{name}");
            assert!(check(&report, KEY).detail.contains(LATER), "{name}");
        }
    }
}

#[test]
fn disclosures_in_the_header_of_a_later_signature_are_e_parse_at_step_1() {
    let bed = Bed::new();
    for presentation in [bed.unbound(), bed.bound(Binding::Key)] {
        for value in [
            json!(presentation.disclosures),
            json!([]),
            json!(7),
            Value::Null,
        ] {
            let bytes = with_header_of_the_second_signature(
                &presentation,
                None,
                json!({"disclosures": value}),
            );
            let report = bed.run(&bytes, None, &[], &bed.options());
            assert_eq!(report.result, Result3::Invalid);
            assert_eq!(failing(&report), [("envelope", Code::Parse)]);
            assert!(!report.checks.iter().any(|check| check.id == KEY));
        }
    }
}

#[test]
fn a_flattened_member_beside_signatures_is_e_parse_at_step_1_and_other_members_are_ignored() {
    let bed = Bed::new();
    let presentation = bed.bound(Binding::Key);
    let token = bed.token(&presentation, &bed.holder, None).compact();
    let bytes = presentation.presented(&token);
    accepted(&bed.run(&bytes, None, &[], &bed.options()));
    let decoy = bed
        .token(&presentation, &bed.stranger, Some(bed.stranger.jwk.clone()))
        .claim("nonce", "n-other")
        .compact();
    for (name, value) in [
        (
            "header",
            json!({"kb_jwt": decoy, "disclosures": presentation.disclosures[..1]}),
        ),
        ("header", json!({})),
        ("protected", json!(presentation.protected[0])),
        ("signature", json!(presentation.signature[0])),
    ] {
        let mut mixed: Value = serde_json::from_slice(&bytes).expect("JSON");
        mixed[name] = value;
        let mixed = serde_json::to_vec(&mixed).expect("JSON");
        let report = bed.run(&mixed, None, &[], &bed.options());
        assert_eq!(report.result, Result3::Invalid, "{name}");
        assert_eq!(failing(&report), [("envelope", Code::Parse)], "{name}");
        assert!(!report.checks.iter().any(|check| check.id == KEY), "{name}");
    }
    let mut extra: Value = serde_json::from_slice(&bytes).expect("JSON");
    extra["unprotected"] = json!({"kb_jwt": decoy});
    extra["kb_jwt"] = json!(decoy);
    extra["x-extra"] = json!(1);
    let extra = serde_json::to_vec(&extra).expect("JSON");
    accepted(&bed.run(&extra, None, &[], &bed.options()));
}

#[test]
fn a_failure_of_step_9_runs_no_later_step_and_keeps_the_checks_of_steps_1_to_8() {
    let bed = Bed::new();
    let good = with_key(&bed, |token| token);
    let bad = with_key(&bed, |token| token.claim("nonce", "n-other"));
    let ids = |report: &Report| -> Vec<String> {
        report.checks.iter().map(|check| check.id.clone()).collect()
    };
    let good_ids = ids(&good);
    let bad_ids = ids(&bad);
    let at = good_ids
        .iter()
        .position(|id| id == KEY)
        .expect("key_binding");
    assert_eq!(
        bad_ids,
        good_ids[..=at],
        "the checks up to step 9 are kept and none follows"
    );
    assert_eq!(bad_ids.last().map(String::as_str), Some(KEY));
    for later in [
        "status",
        "inclusion",
        "attestations",
        "policy_document",
        "nullifiers",
        "prev",
    ] {
        assert!(!bad_ids.iter().any(|id| id == later), "{later} did not run");
        assert!(
            good_ids.iter().any(|id| id == later),
            "{later} runs when step 9 passes"
        );
    }
    for earlier in bad.checks.iter().take(at) {
        assert!(
            matches!(
                earlier.status,
                CheckStatus::Pass | CheckStatus::Warn | CheckStatus::Skipped
            ),
            "{}: {:?}",
            earlier.id,
            earlier.status
        );
        assert_eq!(
            good.checks.iter().find(|check| check.id == earlier.id),
            Some(earlier)
        );
    }
    assert!(bad.status.is_none() && bad.transparency.is_none());
    assert!(bad.claims.is_none() && bad.asserted_by.is_none());
    assert!(good.status.is_some() && good.transparency.is_some());

    let missing = bed.run(
        &bed.bound(Binding::Key).receipt(&bed.disclosures, None),
        None,
        &[],
        &bed.options(),
    );
    let missing_ids = ids(&missing);
    assert_eq!(missing_ids.last().map(String::as_str), Some(KEY));
    assert_eq!(
        missing_ids,
        good_ids[..=at],
        "E_KB_REQUIRED halts in the same place"
    );
}

#[test]
fn an_earlier_failure_is_reported_before_step_9_is_reached() {
    let bed = Bed::new();
    let presentation = bed.bound(Binding::Key);
    let token = bed.token(&presentation, &bed.holder, None);
    let tampered = String::from_utf8(presentation.presented(&token.compact()))
        .expect("text")
        .replace(&presentation.disclosures[0], "WyJ4Il0");
    let report = bed.run(tampered.as_bytes(), None, &[], &bed.options());
    assert_eq!(report.result, Result3::Invalid);
    assert_eq!(report.code(), Some(Code::DisclosureDigest));
    assert!(!report.checks.iter().any(|check| check.id == KEY));
}
