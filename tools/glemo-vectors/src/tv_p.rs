//! The presentation vectors P-001 to P-013 of profile section 6.6: what a verifier does with the disclosures of a
//! receipt (step 8 of section 3.2) and with the key binding of a receipt that is bound to a holder key (step 9).
//!
//! Every receipt is signed for real by the issuer, and the key binding JWTs by the holder key `holder/key-binding`. The
//! expectation of each vector is written beside it from the profile text; no verifier produced it.

use crate::corpus::Corpus;
use crate::fixtures::{Keys, NOW, Spec, decision_receipt};
use crate::manifest::{Entry, Expectation};
use crate::receipt::{KeyBinding, Receipt, SdHashOrder, hash_b64, opaque};
use crate::tv_r::{Ctx, Options, Vector, add_vector, bundle, custom_disclosure, disclosed, salt};
use serde_json::{Value, json};

/// The verifier that the presentations are made for, as in the example of profile section 9.4.
const AUD: &str = "https://audit.regulator.example";
/// The occasion they are made for: 128 bits.
const NONCE: &str = "n-6f1c9b2e4d8a7f30c5a91e0b3d7f4a62";
/// Another occasion, which a verifier may ask for instead: 128 bits as well.
const OTHER_NONCE: &str = "n-b3a50d71c8e2946f1d0a7c3e59f82b46";
/// Another verifier.
const OTHER_AUD: &str = "https://auditor.other.example";
/// A holder presents shortly before the verifier looks at the presentation.
const KB_IAT: u64 = NOW - 30;

const README: &str = "# TV-P: presentation vectors\n\nVectors P-001 to P-013 of the receipt profile: a receipt presented with all, some or defective disclosures, and a receipt that is bound to a holder key presented with and without a key binding JWT. They exercise step 8 (the disclosures) and step 9 (the key binding) of the verification algorithm of section 3.2 over receipts that pass steps 1 to 7.\n\nEach vector has `expected/exit_code` (the exit code of the manifest), `expected/report.json` (the report of the verifier, frozen byte for byte) and `input/receipt.json` (the receipt as it is presented, with its disclosures in `signatures[0].header.disclosures` and its key binding JWT in `signatures[0].header.kb_jwt`), `input/trust.json` (the trust bundle), `input/pin` (the unpadded base64url SHA-256 of the payload of the trust bundle) and `input/options.json`. Its `README.md` says what makes the presentation differ from a valid one. `input/options.json` holds the clock `now` in Unix seconds, `max_skew`, `historical` and `strict_revocation`, and when the vector needs them `i_am_audience` and the two values that a verifier asks a key binding JWT for: `expected_aud`, the audience (`--aud` on the command line), and `expected_nonce`, the nonce (`--nonce`). The expected result, first fatal code, warnings and exit code of each vector are in `../MANIFEST.json`, written from the profile text.\n\nP-001 and P-002 are one receipt: P-001 presents all its disclosures and P-002 only the first, with the same payload and the same signatures, because the disclosures are in the unprotected header, which no signature covers. The claims in the report of P-002 are the ones that P-001 shows minus what was not disclosed. P-003 to P-006 show the rules of step 8. Every receipt of the family is the base receipt of the emitter, which carries two decoy digests in its top-level `_sd` that no disclosure matches, so a verifier that mishandles decoys fails most of these vectors and not only P-013. P-013 is the vector that is about them: it adds six more, three in the top-level `_sd` and one in the `_sd` of each of the three selectors, eight in all, and presents all four disclosures.\n\nP-007 to P-012 show step 9. A receipt that has `cnf` must come with a key binding JWT (RFC 9901 section 4.3) unless the verifier is its audience. The holder key is the ES256 key of the label `holder/key-binding` in `../keys`, derived from a public seed like every other key here and never a real key. `cnf.jkt` is the RFC 7638 thumbprint of that key, which is its `kid` in `../keys/seeds.json`. The key binding JWT is a compact JWS, serialized with RFC 8785 canonical JSON and signed for real with ES256 (RFC 6979, so the same bytes every time): its header is `typ` `kb+jwt`, `alg` `ES256` and the public key of the holder as `jwk`, without `alg` and without any private member, and its claims are `aud`, `iat`, `nonce` and `sd_hash`. `iat` is 30 seconds before the clock of the vector, and the nonces have 128 bits. `sd_hash` is the base64url SHA-256 of the US-ASCII text `protected_0.payload.signature_0~disclosure_1~...~disclosure_k~`, which is the receipt written as an SD-JWT with the first signature and the disclosures of `signatures[0].header.disclosures` in their order (profile section 3.4). Each of these presents the first two disclosures of the receipt.\n\nP-008 and P-009 are the presentation of P-007 byte for byte: the key binding JWT is valid and signed by the holder, and what changes is what the verifier asks for in `input/options.json`, the nonce in P-008 and the audience in P-009. That is how a verifier sees a presentation that was made for another occasion or another verifier. P-010 differs from P-007 only in the `sd_hash` of the key binding JWT, which covers the same disclosures in the other order, and therefore in its signature, which is valid over what it says. P-011 is a receipt bound to the holder key and presented without a key binding JWT, and P-012 is the same receipt verified by its audience (`i_am_audience`), which needs none.\n\nThe issuer keys are valid from 2026-10-02 to 2027-11-01 and every receipt is issued at 2026-11-01 12:00:00 UTC; the clock of a vector is in its `input/options.json`.\n\nRegenerating gives the same bytes; `../README.md` says how to check the directory and how to regenerate it.\n\nLicence: CC0-1.0.\n";

/// A decision receipt of `n` that presents only its first `count` disclosures.
fn presenting(keys: &Keys, n: u64, count: usize) -> Receipt<'_> {
    let mut receipt = decision_receipt(keys, &Spec::new(n));
    receipt.disclosures.truncate(count);
    receipt
}

/// The receipt of P-007 to P-010: bound to the holder key, presenting its first two disclosures with a key binding JWT
/// whose `sd_hash` covers them in `order`.
fn key_bound(keys: &Keys, order: SdHashOrder) -> Vec<u8> {
    presenting(keys, 307, 2)
        .bound_to(&keys.holder)
        .presented_with(KeyBinding {
            holder: &keys.holder,
            iat: KB_IAT,
            aud: AUD.to_owned(),
            nonce: NONCE.to_owned(),
            order,
        })
        .seal()
}

/// A receipt with decoy digests besides the one of each disclosure: in the top-level `_sd` and in the `_sd` of every
/// selector.
fn with_decoys(keys: &Keys, n: u64) -> Receipt<'_> {
    let mut receipt = decision_receipt(keys, &Spec::new(n));
    let mut next = 0_u64;
    let mut decoy = || {
        next += 1;
        Value::from(hash_b64(format!("decoy/{n}/more/{next}").as_bytes()))
    };
    let mut add = |digests: &mut Value, count: usize| {
        let list = digests.as_array_mut().expect("an array");
        list.extend((0..count).map(|_| decoy()));
        list.sort_by(|a, b| a.as_str().cmp(&b.as_str()));
    };
    add(&mut receipt.claims["_sd"], 3);
    for evidence in receipt.claims["evidence"].as_array_mut().expect("evidence") {
        for selector in evidence["selectors"].as_array_mut().expect("selectors") {
            add(&mut selector["_sd"], 1);
        }
    }
    receipt
}

fn posture(bytes: usize, signals: &str) -> crate::receipt::Disclosure {
    custom_disclosure(&json!([
        salt(bytes),
        "posture",
        {"risk_state": "normal", "signals_hash": opaque(signals)}
    ]))
}

#[allow(clippy::too_many_lines)]
fn all(keys: &Keys) -> Vec<Vector> {
    let cx = Ctx {
        keys,
        base: bundle(keys),
    };
    let asking = Options::at(NOW).expecting(AUD, NONCE);
    let mut v = Vec::new();

    v.push(cx.vector(
        "P-001",
        "Every disclosure presented: the claims in full",
        "3.2 step 8",
        "A `decision` receipt presented with all four of its disclosures: the annual income, the monthly debt and the average balance of its selectors, and the pseudonym `sub`. Step 8 verifies each against a digest of the payload and puts the values in the claims of the report, which show the three selector values and `sub`.",
        presenting(keys, 301, 4).seal(),
        cx.valid(),
    ));

    v.push(cx.vector(
        "P-002",
        "A subset of the disclosures presented: the claims in part",
        "3.2 step 8",
        "P-001 presented with only its first disclosure, the annual income. The payload and both signatures are those of P-001, because the disclosures are in the unprotected header, which no signature covers. The digests of the disclosures that were not presented stay hidden in the payload, and the claims of the report show the income and neither the debt, the balance nor `sub`.",
        presenting(keys, 301, 1).seal(),
        cx.valid(),
    ));

    let stray = posture(16, "other");
    let mut r = decision_receipt(keys, &Spec::new(200));
    r.disclosures.push(stray.encoded);
    v.push(cx.vector(
        "P-003",
        "A disclosure whose digest is not in the payload",
        "3.2 step 8",
        "A disclosure that the receipt carries and that no digest of the payload matches. Step 8 rejects it with `E_DISCLOSURE_DIGEST`.",
        r.seal(),
        Expectation::invalid("E_DISCLOSURE_DIGEST"),
    ));

    let mut r = decision_receipt(keys, &Spec::new(201));
    let first = r.disclosures[0].clone();
    r.disclosures.push(first);
    v.push(cx.vector(
        "P-004",
        "A disclosure presented twice",
        "3.2 step 8",
        "A disclosure that the receipt carries twice. Each disclosure appears once, so step 8 rejects the receipt with `E_DISCLOSURE_DIGEST`.",
        r.seal(),
        Expectation::invalid("E_DISCLOSURE_DIGEST"),
    ));

    let on_aud = custom_disclosure(&json!([salt(16), "aud", "urn:glemo:tenant:other"]));
    v.push(cx.vector(
        "P-005",
        "A disclosure that names a claim in the clear",
        "3.2 step 8",
        "A disclosure that names `aud`, a claim that is in the clear in the payload. A disclosed claim must not collide with one that is not hidden, so step 8 rejects it with `E_DISCLOSURE_COLLISION`.",
        disclosed(keys, 202, &[&on_aud]).seal(),
        Expectation::invalid("E_DISCLOSURE_COLLISION"),
    ));

    v.push(cx.vector(
        "P-006",
        "A disclosure with a salt of 64 bits",
        "3.2 step 8",
        "A disclosure of `posture` with a salt of 64 bits, where RFC 9901 asks for at least 128. The receipt is valid and carries the warning `W_SALT_SHORT`.",
        disclosed(keys, 203, &[&posture(8, "signals")]).seal(),
        cx.valid().warns(&["W_SALT_SHORT"]),
    ));

    v.push(
        cx.vector(
            "P-007",
            "A key binding JWT that binds the presentation to the holder, the verifier and the occasion",
            "3.2 step 9, 3.4",
            "A receipt bound to a holder key (`cnf.jkt` is the thumbprint of the key `holder/key-binding`), presented with its first two disclosures and a key binding JWT in `signatures[0].header.kb_jwt`. The holder signed it with ES256 and put its public key in the `jwk` of the header; it names the audience and the nonce that the verifier asks for, was issued 30 seconds before the clock, and its `sd_hash` covers the first signature and the two disclosures in the order of the header. Step 9 verifies every one of those things.",
            key_bound(keys, SdHashOrder::AsPresented),
            cx.valid(),
        )
        .at(asking.clone()),
    );

    v.push(
        cx.vector(
            "P-008",
            "A key binding JWT for another nonce than the verifier asks for",
            "3.2 step 9, 3.4",
            "The presentation of P-007 byte for byte, verified by a verifier that asks for another nonce (`expected_nonce` of `input/options.json`). The key binding JWT is signed by the holder and is right in every other way, so the nonce is the one thing that fails: this is how a verifier sees a presentation that was made for another occasion. Step 9 rejects it with `E_KB_JWT`.",
            key_bound(keys, SdHashOrder::AsPresented),
            Expectation::invalid("E_KB_JWT"),
        )
        .at(Options::at(NOW).expecting(AUD, OTHER_NONCE)),
    );

    v.push(
        cx.vector(
            "P-009",
            "A key binding JWT for another audience than the verifier asks for",
            "3.2 step 9, 3.4",
            "The presentation of P-007 byte for byte, verified by a verifier that is another audience (`expected_aud` of `input/options.json`). The key binding JWT is signed by the holder and is right in every other way, so the audience is the one thing that fails: this is how a verifier sees a presentation that was made for another verifier. Step 9 rejects it with `E_KB_JWT`.",
            key_bound(keys, SdHashOrder::AsPresented),
            Expectation::invalid("E_KB_JWT"),
        )
        .at(Options::at(NOW).expecting(OTHER_AUD, NONCE)),
    );

    v.push(
        cx.vector(
            "P-010",
            "A key binding JWT whose sd_hash covers the disclosures in another order",
            "3.2 step 9, 3.4",
            "As P-007, except that the `sd_hash` of the key binding JWT was computed with the two disclosures in the opposite order to the one of `header.disclosures`, so it differs from the `sd_hash` of P-007, and its ES256 signature, which is valid over what it says, differs with it. Nothing else differs from P-007. Step 9 rejects it with `E_KB_JWT`.",
            key_bound(keys, SdHashOrder::Reversed),
            Expectation::invalid("E_KB_JWT"),
        )
        .at(asking.clone()),
    );

    let bound = || {
        decision_receipt(keys, &Spec::new(204))
            .bound_to(&keys.holder)
            .seal()
    };
    v.push(cx.vector(
        "P-011",
        "A receipt bound to a holder key and presented without a key binding JWT",
        "3.2 step 9, 3.4",
        "The receipt carries `cnf`, the thumbprint of the holder key, and no key binding JWT is given. A receipt that is bound to a holder key must be presented with a key binding JWT, so step 9 rejects it with `E_KB_REQUIRED`.",
        bound(),
        Expectation::invalid("E_KB_REQUIRED"),
    ));

    let mut audience = Options::at(NOW);
    audience.i_am_audience = true;
    v.push(
        cx.vector(
            "P-012",
            "The same receipt verified by its audience",
            "3.2 step 9, 3.4",
            "The receipt of P-011 verified by the party that is its audience (`i_am_audience` in `input/options.json`, `--i-am-audience` on the command line), which needs no key binding. The receipt is valid and step 9 is skipped.",
            bound(),
            cx.valid(),
        )
        .at(audience),
    );

    v.push(cx.vector(
        "P-013",
        "Decoy digests present",
        "3.2 step 8",
        "A receipt with eight decoy digests that no disclosure matches: the two that the base receipt of every vector carries in its top-level `_sd` and six more, three in the top-level `_sd` and one in the `_sd` of each of the three selectors; all four disclosures are presented. A decoy hides how many claims can be disclosed and is not an error: the receipt is valid and the claims of the report carry no `_sd`.",
        with_decoys(keys, 313).seal(),
        cx.valid(),
    ));

    v
}

pub(crate) fn add(corpus: &mut Corpus, entries: &mut Vec<Entry>) {
    let keys = Keys::new();
    corpus.insert("TV-P/README.md", README);
    for vector in all(&keys) {
        add_vector(corpus, entries, "TV-P", vector);
    }
}
