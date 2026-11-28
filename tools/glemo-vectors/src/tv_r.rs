//! The receipt vectors R-001 to R-047 of profile section 6.6 that exercise steps 1 to 7 and 15 of section 3.2.
//!
//! R-030 needs a log inclusion receipt and R-035 belongs to the mandate profile; both are listed in the manifest as
//! deferred. Every other vector is a receipt that is signed for real and is valid except for the one thing it is meant
//! to show. The expectation of each vector is written beside it from the profile text; no verifier produced it.

use crate::bundle::{payload_hash, payload_valid_between, signed};
use crate::corpus::Corpus;
use crate::fixtures::{
    EXP, IAT, ISS, Keys, NOW, Outcome, Spec, authorization_receipt, decision_receipt, mandate,
};
use crate::keys::b64;
use crate::manifest::{Deferred, Entry, Expectation};
use crate::receipt::{Bytes, DecisionSignature, Disclosure, Receipt, SigPlan, hash_b64, opaque};
use base64ct::{Base64, Base64UrlUnpadded, Encoding};
use glemo_verify_core::trust::TrustBundle;
use glemo_verify_core::{Inputs, Report, VerifyOptions, verify_receipt};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};

const BUNDLE_VERSION: u64 = 17;
const BUNDLE_IAT: u64 = IAT - 100_000;
const KEY_NBF: u64 = IAT - 30 * 86_400;
const KEY_EXP: u64 = IAT + 365 * 86_400;

/// The inputs of a verification besides the receipt and the trust bundle.
struct Options {
    now: u64,
    historical: bool,
    strict_revocation: bool,
}

impl Options {
    const fn at(now: u64) -> Self {
        Self {
            now,
            historical: false,
            strict_revocation: false,
        }
    }

    fn render(&self) -> String {
        format!(
            "{{\"historical\":{},\"max_skew\":300,\"now\":{},\"strict_revocation\":{}}}\n",
            self.historical, self.now, self.strict_revocation
        )
    }
}

#[derive(Clone)]
struct Bundle {
    bytes: Vec<u8>,
    pin: String,
}

impl Options {
    fn verify_options(&self) -> VerifyOptions {
        let mut options = VerifyOptions::new(self.now);
        options.historical = self.historical;
        options.strict_revocation = self.strict_revocation;
        options
    }
}

struct Vector {
    id: &'static str,
    title: &'static str,
    section: &'static str,
    description: &'static str,
    receipt: Vec<u8>,
    bundle: Bundle,
    options: Options,
    extra: Vec<(&'static str, Vec<u8>)>,
    expectation: Expectation,
}

/// The trust bundle of the vectors, with `edit` applied to its payload before it is signed and pinned.
fn bundle_with(keys: &Keys, iat: u64, edit: impl FnOnce(&mut Value)) -> Bundle {
    let mut payload = payload_valid_between(BUNDLE_VERSION, iat, &keys.roots, KEY_NBF, KEY_EXP);
    payload["issuers"][0]["keys"]
        .as_array_mut()
        .expect("an array")
        .push(keys.issuer_es256_alt.entry(KEY_NBF, KEY_EXP));
    payload["deciders"][0]["keys"]
        .as_array_mut()
        .expect("an array")
        .push(keys.decider_alt.entry(KEY_NBF, KEY_EXP));
    payload["cosigners"] = json!([{
        "id": "cosigner-bank-a",
        "role": "bank",
        "keys": [keys.cosigner.entry(KEY_NBF, KEY_EXP)]
    }]);
    edit(&mut payload);
    Bundle {
        bytes: signed(&payload, &keys.roots),
        pin: b64(&payload_hash(&payload)),
    }
}

fn bundle(keys: &Keys) -> Bundle {
    bundle_with(keys, BUNDLE_IAT, |_| {})
}

/// Sets the member at `pointer`, adding it to its parent object when it is not there.
fn set(value: &mut Value, pointer: &str, new: impl Into<Value>) {
    if let Some(member) = value.pointer_mut(pointer) {
        *member = new.into();
        return;
    }
    let (parent, name) = pointer.rsplit_once('/').expect("a pointer with a parent");
    value
        .pointer_mut(parent)
        .and_then(Value::as_object_mut)
        .expect("an object")
        .insert(name.to_owned(), new.into());
}

fn remove(value: &mut Value, pointer: &str) {
    let (parent, name) = pointer.rsplit_once('/').expect("a pointer with a parent");
    value
        .pointer_mut(parent)
        .and_then(Value::as_object_mut)
        .expect("an object")
        .remove(name)
        .expect("the member exists");
}

fn spec(n: u64, f: impl FnOnce(&mut Spec)) -> Spec {
    let mut spec = Spec::new(n);
    f(&mut spec);
    spec
}

struct Ctx<'k> {
    keys: &'k Keys,
    base: Bundle,
}

impl Vector {
    fn with_bundle(mut self, bundle: Bundle) -> Self {
        self.bundle = bundle;
        self
    }

    fn at(mut self, options: Options) -> Self {
        self.options = options;
        self
    }

    fn with_input(mut self, name: &'static str, bytes: Vec<u8>) -> Self {
        self.extra.push((name, bytes));
        self
    }
}

impl Ctx<'_> {
    /// A vector with the standard trust bundle and the standard clock.
    fn vector(
        &self,
        id: &'static str,
        title: &'static str,
        section: &'static str,
        description: &'static str,
        receipt: Vec<u8>,
        expectation: Expectation,
    ) -> Vector {
        Vector {
            id,
            title,
            section,
            description,
            receipt,
            bundle: self.base.clone(),
            options: Options::at(NOW),
            extra: Vec::new(),
            expectation,
        }
    }

    fn valid(&self) -> Expectation {
        Expectation::valid().asserted_by(self.keys.decider.kid.clone())
    }

    fn decision(&self, n: u64) -> Receipt<'_> {
        decision_receipt(self.keys, &Spec::new(n))
    }
}

#[allow(clippy::too_many_lines)]
fn all(keys: &Keys) -> Vec<Vector> {
    let cx = Ctx {
        keys,
        base: bundle(keys),
    };
    let mut v = Vec::new();

    v.push(cx.vector(
        "R-001",
        "A decision receipt that reports MET on two sources",
        "9.1, 3.2 steps 1 to 7",
        "A `decision` receipt of mode `client_runtime` with outcome `MET`. Its evidence has two sources: a TLS session attested by two attestors, one `K` on AWS Nitro of operator `glemo` and one `T` on GCP TDX of operator `neutral-auditor`, and an open finance API read by a `fetcher`. It is the receipt of the profile example with neutral names. The bank signed the decision, and the issuer signed the payload with ES256 and ML-DSA-65. Every check passes.",
        cx.decision(1).seal(),
        cx.valid(),
    ));

    v.push(cx.vector(
        "R-002",
        "A decision receipt that reports NOT_MET with one reason code",
        "9.1, 3.2 steps 1 to 7",
        "As R-001, but the debt ratio is above the limit: the outcome is `NOT_MET` with the reason code `DTI_ABOVE_MAX` from rule `R-104`. A `NOT_MET` receipt is as valid as a `MET` one; the verifier reports who asserted the decision, not whether the subject qualified.",
        decision_receipt(keys, &spec(2, |s| s.outcome = Outcome::NotMet)).seal(),
        cx.valid(),
    ));

    v.push(cx.vector(
        "R-003",
        "A decision receipt that reports NOT_CHECKABLE",
        "2.5.3, 3.2 steps 1 to 7",
        "The outcome is `NOT_CHECKABLE` with the reason code `SOURCE_UNAVAILABLE`, which section 2.5.3 requires for that outcome, and the decision mode is `evidence`, the other mode in which the bank signs the decision. The receipt is signed and registered like any other: the absence of a receipt is never a result.",
        decision_receipt(
            keys,
            &spec(3, |s| {
                s.outcome = Outcome::NotCheckable;
                s.mode = "evidence";
            }),
        )
        .seal(),
        cx.valid(),
    ));

    let mut r = decision_receipt(keys, &spec(4, |s| s.outcome = Outcome::NotMet));
    set(&mut r.claims, "/decision/reason_codes", json!([]));
    v.push(cx.vector(
        "R-004",
        "NOT_MET without a reason code",
        "2.5.3, 3.2 step 3",
        "The outcome is `NOT_MET` and `reason_codes` is empty. Every `NOT_MET` and `NOT_CHECKABLE` decision must carry at least one. The bank's decision signature covers the decision as it is, so the signatures are valid and only the schema is wrong.",
        r.seal(),
        Expectation::invalid("E_REASON_REQUIRED"),
    ));

    let mut r = cx.decision(5);
    r.signatures[0].bytes = Bytes::OverAnotherMessage;
    v.push(cx.vector(
        "R-005",
        "An ES256 signature that does not verify",
        "3.2 step 6",
        "The first signature is a well-formed ES256 signature by the right key, with `s` in the low half, but over another message. The ML-DSA-65 signature is valid. Every check before step 6 passes and the key is the one the receipt names.",
        r.seal(),
        Expectation::invalid("E_SIG_INVALID"),
    ));

    let mut r = cx.decision(6);
    r.signatures[1].bytes = Bytes::OverAnotherMessage;
    v.push(cx.vector(
        "R-006",
        "An ML-DSA-65 signature that does not verify",
        "3.2 step 6",
        "The second signature is a well-formed ML-DSA-65 signature by the right key, but over another message. The ES256 signature is valid. Both signatures are verified, so the receipt is rejected although the classical signature holds.",
        r.seal(),
        Expectation::invalid("E_SIG_INVALID"),
    ));

    let mut r = cx.decision(7);
    r.signatures.truncate(1);
    v.push(cx.vector(
        "R-007",
        "The ML-DSA-65 signature is removed",
        "3.2 step 4",
        "The receipt carries only the ES256 signature, which is valid, while `sig_policy.signers` lists both algorithms. Removing the post-quantum signature is the downgrade that the signature policy exists to stop.",
        r.seal(),
        Expectation::invalid("E_SIG_POLICY_UNMET"),
    ));

    let mut r = cx.decision(8);
    r.signatures[0] = SigPlan::new(&keys.es384);
    v.push(cx.vector(
        "R-008",
        "The ES256 signature is replaced by a valid ES384 signature",
        "3.1.2, 3.2 step 2",
        "The first signature is a valid ECDSA P-384 SHA-384 signature under the header `alg: ES384` and the thumbprint of the P-384 key that `keys/seeds.json` lists as `other/es384`. The algorithm is outside the closed list of section 3.1.2, so the verifier rejects it before it tries to verify anything. The ML-DSA-65 signature is valid.",
        r.seal(),
        Expectation::invalid("E_ALG_NOT_ALLOWED"),
    ));

    let mut r = cx.decision(9);
    r.signatures[0] = SigPlan::new(&keys.issuer_es256_alt);
    v.push(cx.vector(
        "R-009",
        "The kid is another valid key of the same algorithm",
        "2.5.8, 3.2 step 4",
        "The first signature is made by `issuer/es256-alt`, a second ES256 key of the issuer that the trust bundle lists and that is valid at `iat`, under a header that names that key, so the signature verifies. But `sig_policy.signers[0]` names `issuer/es256`. A signature by another published key of the same algorithm is not the signature the policy requires.",
        r.seal(),
        Expectation::invalid("E_SIG_POLICY_UNMET"),
    ));

    let mut r = cx.decision(10);
    r.signatures[0] = SigPlan::new(&keys.issuer_es256).set("typ", "JWT");
    v.push(cx.vector(
        "R-010",
        "A protected header with another typ",
        "2.2, 3.2 step 2",
        "The first protected header says `typ: JWT` instead of `glemo-receipt+jwt`, and the signature is valid over that header.",
        r.seal(),
        Expectation::invalid("E_TYP"),
    ));

    let certificate = Base64::encode_string(&Sha256::digest(b"an opaque certificate"));
    let mut r = cx.decision(11);
    r.signatures[0] = SigPlan::new(&keys.issuer_es256).set("x5c", json!([certificate]));
    v.push(cx.vector(
        "R-011",
        "A protected header with x5c",
        "2.2, 3.2 step 2",
        "The first protected header carries an `x5c` member. Trust comes from the trust bundle and never from embedded material, so the member is rejected whatever it holds; here it holds an opaque string that is never parsed. The signature is valid over the header.",
        r.seal(),
        Expectation::invalid("E_HEADER_FORBIDDEN"),
    ));

    let mut r = cx.decision(12);
    r.signatures[0] = SigPlan::new(&keys.issuer_es256)
        .set("crit", json!(["com.example.ext"]))
        .set("com.example.ext", true);
    v.push(cx.vector(
        "R-012",
        "A protected header with a crit entry nobody understands",
        "2.2, 3.2 step 2",
        "The first protected header lists `com.example.ext` in `crit` and carries it, as RFC 7515 section 4.1.11 requires. No version of the profile defines it, so the verifier cannot process the receipt. The signature is valid over the header.",
        r.seal(),
        Expectation::invalid("E_CRIT_UNSUPPORTED"),
    ));

    let mut r = cx.decision(13);
    set(&mut r.claims, "/crit_claims", json!(["future_claim"]));
    set(&mut r.claims, "/future_claim", json!({"rail": "example"}));
    v.push(cx.vector(
        "R-013",
        "A crit_claims entry nobody understands",
        "1.5, 3.2 step 3",
        "The payload names `future_claim` in `crit_claims` and carries it. A verifier that does not understand a claim named there must fail, because the meaning of the receipt may depend on it.",
        r.seal(),
        Expectation::invalid("E_CRIT_UNSUPPORTED"),
    ));

    let mut r = cx.decision(14);
    set(&mut r.claims, "/profile", "glemo-receipt/2.0");
    v.push(cx.vector(
        "R-014",
        "Another major version of the profile",
        "1.4, 3.2 step 3",
        "The payload says `profile: glemo-receipt/2.0`. A verifier of version 1 rejects another major version, and nothing else about the receipt is looked at.",
        r.seal(),
        Expectation::invalid("E_PROFILE_UNSUPPORTED"),
    ));

    let mut r = cx.decision(15);
    set(&mut r.claims, "/profile", "glemo-receipt/1.3");
    set(
        &mut r.claims,
        "/settlement_hint",
        json!({"rail": "example"}),
    );
    v.push(cx.vector(
        "R-015",
        "A higher minor version with a claim the verifier does not know",
        "1.4, 1.5, 3.2 step 3",
        "The payload says `profile: glemo-receipt/1.3` and carries a top-level claim `settlement_hint` that version 1.0 does not define and `crit_claims` does not name. A verifier accepts a higher minor version and ignores what it does not understand.",
        r.seal(),
        cx.valid(),
    ));

    v.push(
        cx.vector(
            "R-016",
            "An iat in the future beyond the skew",
            "3.2 step 7",
            "The receipt is valid, and the clock in `input/options.json` is 400 seconds before its `iat`, which is beyond the 300 seconds of skew.",
            cx.decision(16).seal(),
            Expectation::invalid("E_TIME_IAT_FUTURE"),
        )
        .at(Options::at(IAT - 400)),
    );
    v.push(
        cx.vector(
            "R-017",
            "An iat in the future within the skew",
            "3.2 step 7",
            "The receipt is valid, and the clock is 200 seconds before its `iat`, which is within the skew.",
            cx.decision(17).seal(),
            cx.valid(),
        )
        .at(Options::at(IAT - 200)),
    );
    v.push(
        cx.vector(
            "R-018",
            "An expired receipt in operational mode",
            "3.2 step 7, 3.6",
            "The receipt is valid, and the clock is 301 seconds after its `exp`, which is beyond the skew. In operational mode an expired assertion is fatal.",
            cx.decision(18).seal(),
            Expectation::invalid("E_TIME_EXP"),
        )
        .at(Options::at(EXP + 301)),
    );
    v.push(
        cx.vector(
            "R-019",
            "An expired receipt in historical mode",
            "3.2 step 7, 3.6",
            "The same clock as R-018 with `historical` set. An expired receipt stays verifiable as a historical record, so `exp` is a warning.",
            cx.decision(19).seal(),
            cx.valid().warns(&["W_EXPIRED"]),
        )
        .at(Options {
            now: EXP + 301,
            historical: true,
            strict_revocation: false,
        }),
    );

    let mut r = authorization_receipt(keys, 20);
    remove(&mut r.claims, "/mandate");
    v.push(cx.vector(
        "R-020",
        "An authorization receipt without a mandate",
        "2.5.4, 3.2 step 3",
        "A `kind: authorization` receipt whose `mandate` object is missing. In an authorization receipt `decision` has no `mode`, no signer and no signature, because the authorization service decides and the issuer is its only signer; every other claim is as in the profile example of section 9.7.4.",
        r.seal(),
        Expectation::invalid("E_SCHEMA"),
    ));

    let mut r = cx.decision(21);
    set(&mut r.claims, "/mandate", mandate());
    v.push(cx.vector(
        "R-021",
        "A decision receipt with a mandate",
        "2.5.4, 3.2 step 3",
        "A `kind: decision` receipt that carries a `mandate` object, which only an authorization receipt may carry.",
        r.seal(),
        Expectation::invalid("E_SCHEMA"),
    ));

    let mut r = cx.decision(22);
    set(&mut r.claims, "/evidence/1/trust_level", "cryptographic");
    v.push(cx.vector(
        "R-022",
        "The api mode with the trust level cryptographic",
        "2.6.5, 3.2 step 3",
        "The second source is read in `api` mode, whose trust level is `operational`, but the receipt claims `cryptographic`. The table of section 2.6.5 does not allow that combination.",
        r.seal(),
        Expectation::invalid("E_TRUST_LEVEL_INCONSISTENT"),
    ));

    let mut r = cx.decision(23);
    let mut second = r.claims["evidence"][0]["attestors"][1].clone();
    second["role"] = "K".into();
    set(&mut r.claims, "/evidence/0/attestors/1", second);
    v.push(cx.vector(
        "R-023",
        "A two-attestor source with two K",
        "2.5.1, 3.2 step 3",
        "The first source lists two attestors of role `K` and none of role `T`. Their operators and platforms differ, so the only defect is the roles.",
        r.seal(),
        Expectation::invalid("E_ATTESTOR_SET"),
    ));

    let mut r = cx.decision(24);
    set(&mut r.claims, "/evidence/0/attestors/1/operator", "glemo");
    v.push(cx.vector(
        "R-024",
        "A two-attestor source with one operator",
        "2.5.1, 3.2 step 3",
        "The `K` and the `T` attestor of the first source are both operated by `glemo`, on different platforms. The two attestors must be of different operators.",
        r.seal(),
        Expectation::invalid("E_ATTESTOR_SET"),
    ));

    let mut r = cx.decision(25);
    r.signatures[0].bytes = Bytes::HighS;
    v.push(cx.vector(
        "R-025",
        "An ES256 signature with a high s",
        "3.1.1 step 6, 3.2 step 6",
        "The first signature is `(r, n - s)` for a valid signature `(r, s)`, so it is a valid ECDSA signature, but `s` is in the upper half of the group order. The profile rejects it to rule out the trivial malleability of ECDSA.",
        r.seal(),
        Expectation::invalid("E_SIG_HIGH_S"),
    ));

    v.push(
        cx.vector(
            "R-026",
            "A key that expired before iat",
            "3.2 step 5",
            "The receipt is valid, but the trust bundle lists the ES256 key of the issuer with an `exp` one day before the `iat` of the receipt. A key that expired after it signed would be fine; this one had expired when it signed.",
            cx.decision(26).seal(),
            Expectation::invalid("E_KEY_NOT_VALID_AT_IAT"),
        )
        .with_bundle(bundle_with(keys, BUNDLE_IAT, |p| {
            set(p, "/issuers/0/keys/0/exp", IAT - 86_400);
        })),
    );
    v.push(
        cx.vector(
            "R-027",
            "A key revoked before iat",
            "3.2 step 5",
            "The receipt is valid, but the trust bundle, issued after the revocation, lists the ES256 key of the issuer with `revoked_at` one hour before the `iat` of the receipt: the key was already compromised when it signed.",
            cx.decision(27).seal(),
            Expectation::invalid("E_KEY_REVOKED"),
        )
        .with_bundle(bundle_with(keys, IAT - 1_800, |p| {
            set(p, "/issuers/0/keys/0/revoked_at", IAT - 3_600);
        })),
    );
    let revoked_after = || {
        bundle_with(keys, IAT + 90_000, |p| {
            set(p, "/issuers/0/keys/0/revoked_at", IAT + 86_400);
        })
    };
    v.push(
        cx.vector(
            "R-028",
            "A key revoked after iat, without an inclusion receipt",
            "3.2 step 5, 3.5",
            "The receipt is valid, and the trust bundle lists the ES256 key of the issuer with `revoked_at` one day after the `iat` of the receipt. Without a log entry that orders the receipt before the revocation, the `iat` is only the word of whoever held the key, so the verifier warns.",
            cx.decision(28).seal(),
            cx.valid().warns(&["W_KEY_REVOKED_AFTER_IAT"]),
        )
        .with_bundle(revoked_after())
        .at(Options::at(IAT + 90_100)),
    );
    v.push(
        cx.vector(
            "R-029",
            "A key revoked after iat, with strict revocation",
            "3.2 step 5, 3.5",
            "The inputs of R-028 with `strict_revocation` set, which turns the warning into a failure. The registry has no code of its own for it, so the failure is `E_KEY_REVOKED`.",
            cx.decision(29).seal(),
            Expectation::invalid("E_KEY_REVOKED"),
        )
        .with_bundle(revoked_after())
        .at(Options {
            now: IAT + 90_100,
            historical: false,
            strict_revocation: true,
        }),
    );

    let mut r = cx.decision(31);
    set(&mut r.claims, "/hash_alg", "sha-512");
    v.push(cx.vector(
        "R-031",
        "A hash algorithm other than sha-256",
        "1.2, 3.2 step 3",
        "The payload says `hash_alg: sha-512`. Version 1 of the profile hashes with SHA-256 only.",
        r.seal(),
        Expectation::invalid("E_HASH_ALG"),
    ));

    let mut r = cx.decision(32);
    r.padding = 262_144;
    v.push(cx.vector(
        "R-032",
        "A receipt object of more than 256 KiB",
        "2.8, 3.2 step 1",
        "The object is a valid receipt plus an unprotected header member of 262,144 characters, which makes it larger than 256 KiB (262,144 bytes). The size is checked before anything is parsed.",
        r.seal(),
        Expectation::invalid("E_SIZE"),
    ));

    let mut r = cx.decision(33);
    set(
        &mut r.claims,
        "/sig_policy/cosigners",
        json!([{"alg": "ES256", "kid": keys.cosigner.kid, "role": "bank", "required": true}]),
    );
    v.push(cx.vector(
        "R-033",
        "A required cosigner is missing",
        "2.5.8, 3.2 steps 4 and 6",
        "`sig_policy.cosigners` lists the bank's key with `required: true`, and the receipt carries only the two issuer signatures. The key is the one that the trust bundle lists in its `cosigners` registry with the role `bank`.",
        r.seal(),
        Expectation::invalid("E_SIG_POLICY_UNMET"),
    ));

    let mut r = cx.decision(34);
    set(
        &mut r.claims,
        "/sig_policy/cosigners",
        json!([{"alg": "ES256", "kid": keys.cosigner.kid, "role": "bank", "required": false}]),
    );
    r.signatures
        .push(SigPlan::new(&keys.cosigner).with_bytes(Bytes::OverAnotherMessage));
    v.push(cx.vector(
        "R-034",
        "An optional cosigner whose signature is invalid",
        "2.5.8, 3.2 step 6",
        "`sig_policy.cosigners` lists the bank's key with `required: false` and the receipt carries a third signature by that key that is well-formed but over another message. The two issuer signatures are valid, so the receipt is accepted with a warning.",
        r.seal(),
        cx.valid().warns(&["W_COSIGNER_INVALID"]),
    ));

    let previous = cx.decision(360);
    let (previous_jti, previous_txn) = (
        previous.claims["jti"].clone(),
        previous.claims["txn"].clone(),
    );
    let previous = previous.seal();
    let mut r = cx.decision(36);
    set(&mut r.claims, "/txn", previous_txn);
    set(
        &mut r.claims,
        "/prev",
        json!({"jti": previous_jti, "payload_hash": opaque("not the payload of the previous receipt")}),
    );
    v.push(
        cx.vector(
            "R-036",
            "A prev hash that is not the previous receipt",
            "2.4, 3.2 step 15",
            "The receipt names a previous receipt of the same transaction in `prev`, and `input/prev.json` is that receipt, but `prev.payload_hash` is not the SHA-256 of its payload. The receipt is otherwise valid, so the mismatch is a warning.",
            r.seal(),
            cx.valid().warns(&["W_PREV_MISMATCH"]),
        )
        .with_input("prev.json", previous),
    );

    let mut r = cx.decision(37);
    set(
        &mut r.claims,
        "/ext",
        json!({"com.example.score_band": "B"}),
    );
    v.push(cx.vector(
        "R-037",
        "A private claim in ext",
        "1.5, 3.2 step 3",
        "The payload carries `ext` with the private claim `com.example.score_band`, named with a reversed domain as section 1.5 requires. Private claims are ignored.",
        r.seal(),
        cx.valid(),
    ));

    let mut r = cx.decision(38);
    set(
        &mut r.claims,
        "/evidence/1/selectors/1/path",
        "$.accounts[*].balances.average_90d",
    );
    v.push(cx.vector(
        "R-038",
        "A selector path with a wildcard",
        "2.7.2, 3.2 step 3",
        "The path of a selector is `$.accounts[*].balances.average_90d`. The profile admits only `.name` and `[index]` segments, so no path can name more than one value.",
        r.seal(),
        Expectation::invalid("E_SCHEMA"),
    ));

    let mut r = cx.decision(39);
    remove(&mut r.claims, "/sig_policy/decision_signer");
    v.push(cx.vector(
        "R-039",
        "A client_runtime decision without a decision signer",
        "2.5.8, 3.2 step 4b",
        "The decision has mode `client_runtime`, a `signed_by` and a valid signature, but `sig_policy` does not declare a `decision_signer`. Without the declaration the policy does not say whose decision it is.",
        r.seal(),
        Expectation::invalid("E_DECISION_SIGNER_POLICY"),
    ));

    let mut r = cx.decision(40);
    set(
        &mut r.claims,
        "/decision/signed_by",
        keys.decider_alt.kid.clone(),
    );
    v.push(cx.vector(
        "R-040",
        "decision.signed_by is not the declared decision signer",
        "2.5.3, 3.2 step 4b",
        "`decision.signed_by` names `decider/bank-a-alt`, another key of the bank in the trust bundle, while `sig_policy.decision_signer` declares `decider/bank-a`. The decision signature is by the declared key and covers the decision as it says.",
        r.seal(),
        Expectation::invalid("E_DECISION_SIGNER_MISMATCH"),
    ));

    let mut r = cx.decision(41);
    r.decision_signature = DecisionSignature::Absent;
    v.push(cx.vector(
        "R-041",
        "A declared decision signer without a decision signature",
        "2.5.3, 3.2 step 4b",
        "`sig_policy.decision_signer` is declared with `required: true` and `decision.signed_by` names it, but the decision has no `signature`.",
        r.seal(),
        Expectation::invalid("E_DECISION_SIGNER_MISSING"),
    ));

    v.push(
        cx.vector(
            "R-042",
            "The decision key has no decision-signer purpose in the trust bundle",
            "3.2 step 4b",
            "The decision is signed by `decider/bank-a`, and the signature is valid. In the trust bundle that key is listed only as a witness key and not among the keys of the bank's operator `operator-bank-a`, so it has no decision-signer purpose.",
            cx.decision(42).seal(),
            Expectation::invalid("E_DECISION_KEY_UNKNOWN"),
        )
        .with_bundle(bundle_with(keys, BUNDLE_IAT, |p| {
            let key = keys.decider.entry(KEY_NBF, KEY_EXP);
            p["deciders"][0]["keys"]
                .as_array_mut()
                .expect("an array")
                .retain(|entry| entry["kid"] != keys.decider.kid.as_str());
            p["witnesses"]
                .as_array_mut()
                .expect("an array")
                .push(json!({"id": "witness-bank-a-signing", "keys": [key]}));
        })),
    );

    let mut r = cx.decision(43);
    r.claims["sig_policy"]["issuer_scope"]
        .as_array_mut()
        .expect("an array")
        .push("decision".into());
    v.push(cx.vector(
        "R-043",
        "The issuer scope includes decision in client_runtime mode",
        "2.5.8, 3.2 step 4b",
        "`sig_policy.issuer_scope` lists `decision`, which would make the issuer assert a decision that the bank signed.",
        r.seal(),
        Expectation::invalid("E_ISSUER_SCOPE"),
    ));

    v.push(cx.vector(
        "R-044",
        "A well-formed issuer_verdict decision",
        "2.5.3, 3.2 step 4b",
        "The decision mode is `issuer_verdict`: there is no decision signer and no decision signature, and `issuer_scope` includes `decision`, so the issuer asserts the decision. The mode must not be emitted in version 1, so the verifier accepts the receipt with a warning, and `asserted_by.decision` is the issuer.",
        decision_receipt(keys, &spec(44, |s| s.mode = "issuer_verdict")).seal(),
        Expectation::valid()
            .warns(&["W_MODE_ISSUER_VERDICT"])
            .asserted_by(ISS),
    ));

    v.push(cx.vector(
        "R-045",
        "A valid client_runtime decision names the bank as the asserter",
        "3.2 step 4b",
        "A receipt with a single two-attestor source and mode `client_runtime`. Everything passes, and `asserted_by.decision` is the thumbprint of the bank's decision key, not the issuer.",
        decision_receipt(keys, &spec(45, |s| s.two_sources = false)).seal(),
        cx.valid(),
    ));

    let mut r = cx.decision(46);
    r.decision_signature = DecisionSignature::OverAnotherMessage;
    v.push(cx.vector(
        "R-046",
        "A decision signature that does not verify",
        "3.2 step 4b",
        "`decision.signature.sig` is a well-formed ES256 signature by the declared decision key but over another message. The issuer signatures are valid and cover the payload as it is.",
        r.seal(),
        Expectation::invalid("E_DECISION_SIG_INVALID"),
    ));

    let mut r = cx.decision(47);
    r.signatures.push(SigPlan::new(&keys.decider));
    v.push(cx.vector(
        "R-047",
        "A third signature that is the decider's",
        "2.1, 2.5.3, 3.2 step 4",
        "The receipt carries a third entry in `signatures`, a valid ES256 signature by the bank's decision key over the receipt. The decision signature belongs in the payload, so the receipt carries a signature beyond the signers of `sig_policy` that matches no declared cosigner, which step 4 of section 3.2 rejects.",
        r.seal(),
        Expectation::invalid("E_SIG_UNEXPECTED"),
    ));

    v
}

const README: &str = "# TV-R: receipt vectors\n\nVectors R-001 to R-047 of the receipt profile, except the two that other slices own: R-030 needs a log inclusion receipt and R-035 belongs to the mandate profile. They are listed in `../MANIFEST.json` as deferred. The vectors here exercise steps 1 to 7 and step 15 of the verification algorithm of section 3.2.\n\nEach vector has `expected/exit_code` (the exit code of the manifest), `expected/report.json` (the report of the verifier, frozen byte for byte) and `input/receipt.json` (the receipt), `input/trust.json` (the trust bundle), `input/pin` (the unpadded base64url SHA-256 of the payload of the trust bundle, the anchor the bundle is accepted against), `input/options.json` (the clock `now` in Unix seconds, `max_skew`, `historical` and `strict_revocation`) and, when the vector needs it, `input/prev.json` (the previous receipt). Its `README.md` says what makes the receipt differ from a valid one.\n\nEvery negative vector fails the one check that it names and is otherwise well-formed: signatures that are meant to be valid are made for real, with ES256 (RFC 6979, low `s`) and ML-DSA-65 (the deterministic variant) from the public seeds in `../keys`. The expected result, first fatal code, warnings and exit code of each vector are in `../MANIFEST.json`. The expected report of a vector, `expected/report.json`, is what the verifier of this repository reports for the vector, written by the emitter so that one command reproduces the corpus. It is checked against the manifest, not the other way round: where the two differ the manifest, which was written from the profile text, decides. A valid report lists the warnings `W_STATUS_UNKNOWN` and `W_INCLUSION_UNKNOWN` that the absence of a status list and of an inclusion receipt produces (section 3.8); the manifest leaves those two out of `warnings`, and an invalid report stops at its first failing step and does not reach them.\n\nThe issuer keys are valid from 2026-10-02 to 2027-11-01 and every receipt is issued at 2026-11-01 12:00:00 UTC; the clock of a vector is in its `input/options.json`.\n\nRegenerating gives the same bytes; `../README.md` says how to check the directory and how to regenerate it.\n\nLicence: CC0-1.0.\n";

fn trust_bundle(vector: &Vector) -> TrustBundle {
    let pin: [u8; 32] = Base64UrlUnpadded::decode_vec(&vector.bundle.pin)
        .ok()
        .and_then(|bytes| bytes.try_into().ok())
        .expect("a 32-byte pin");
    TrustBundle::from_anchor(&vector.bundle.bytes, &pin)
        .expect("the trust bundle of a vector matches its pin")
}

/// The report of the verifier over the inputs of `vector`.
fn verify(vector: &Vector, edit: impl FnOnce(&mut Inputs<'_>)) -> Report {
    let bundle = trust_bundle(vector);
    let mut inputs = Inputs::new(&bundle);
    inputs.prev_receipt = vector
        .extra
        .iter()
        .find(|(name, _)| *name == "prev.json")
        .map(|(_, bytes)| bytes.as_slice());
    edit(&mut inputs);
    verify_receipt(&vector.receipt, &inputs, &vector.options.verify_options())
}

/// What `expected/report.json` freezes: the report of the verifier over the inputs of `vector`.
fn report(vector: &Vector) -> String {
    verify(vector, |_| {}).to_json()
}

fn readme(vector: &Vector) -> String {
    let inputs = if vector.extra.is_empty() {
        String::new()
    } else {
        let names: Vec<String> = vector
            .extra
            .iter()
            .map(|(name, _)| format!("`input/{name}`"))
            .collect();
        format!(" {} is the previous receipt.", names.join(" and "))
    };
    let mut options = vec![format!("the clock is Unix time {}", vector.options.now)];
    if vector.options.historical {
        options.push("`historical` is set".to_owned());
    }
    if vector.options.strict_revocation {
        options.push("`strict_revocation` is set".to_owned());
    }
    let expectation = &vector.expectation;
    let outcome = match expectation.code {
        Some(code) => format!(
            "The receipt is `{}` with `{code}` as its first fatal check, and the exit code is {}.",
            expectation.result,
            expectation.exit_code.unwrap_or_default()
        ),
        None => {
            let warnings = if expectation.warnings.is_empty() {
                "no warning of its own".to_owned()
            } else {
                format!("the warning `{}`", expectation.warnings.join("`, `"))
            };
            let asserted = expectation
                .asserted_by_decision
                .as_ref()
                .map_or(String::new(), |decision| {
                    format!(" The decision is asserted by `{decision}`.")
                });
            format!("The receipt is `valid` with {warnings}, and the exit code is 0.{asserted}")
        }
    };
    format!(
        "# {id}: {title}\n\nProfile reference: section {section}.\n\n{description}\n\n`input/receipt.json` is the receipt and `input/trust.json` is the trust bundle, anchored by `input/pin`; {options}.{inputs}\n\n{outcome} The expectations are in `../../MANIFEST.json`.\n\nThe keys are derived from public seeds and are not production keys.\n\nLicence: CC0-1.0.\n",
        id = vector.id,
        title = vector.title,
        section = vector.section,
        description = vector.description,
        options = options.join(" and "),
    )
}

pub(crate) fn add(corpus: &mut Corpus, entries: &mut Vec<Entry>) {
    let keys = Keys::new();
    corpus.insert("TV-R/README.md", README);
    for vector in all(&keys) {
        let id = vector.id;
        corpus.insert(format!("TV-R/{id}/README.md"), readme(&vector));
        corpus.insert(
            format!("TV-R/{id}/input/receipt.json"),
            vector.receipt.clone(),
        );
        corpus.insert(
            format!("TV-R/{id}/input/trust.json"),
            vector.bundle.bytes.clone(),
        );
        corpus.insert(format!("TV-R/{id}/input/pin"), vector.bundle.pin.clone());
        corpus.insert(
            format!("TV-R/{id}/input/options.json"),
            vector.options.render(),
        );
        corpus.insert(
            format!("TV-R/{id}/expected/exit_code"),
            format!(
                "{}\n",
                vector
                    .expectation
                    .exit_code
                    .expect("a receipt has an exit code")
            ),
        );
        for (name, bytes) in &vector.extra {
            corpus.insert(format!("TV-R/{id}/input/{name}"), bytes.clone());
        }
        corpus.insert(
            format!("TV-R/{id}/expected/report.json"),
            report(&vector).into_bytes(),
        );
        entries.push(Entry {
            id: id.to_owned(),
            suite: "TV-R",
            title: vector.title.to_owned(),
            section: vector.section.to_owned(),
            command: Some("receipt"),
            expectation: Some(vector.expectation),
            deferred: None,
        });
    }
    add_authorization_fixture(corpus, &keys);
    add_disclosure_fixtures(corpus, &keys);
    entries.push(Entry {
        id: "R-030".to_owned(),
        suite: "TV-R",
        title: "A key revoked after iat, with an inclusion receipt that orders the receipt first".to_owned(),
        section: "3.2 step 5, 3.5".to_owned(),
        command: Some("receipt"),
        expectation: None,
        deferred: Some(Deferred {
            slice: "3, transparency log",
            reason: "needs the inclusion receipt and the checkpoint of the log, which step 11 verifies",
        }),
    });
    entries.push(Entry {
        id: "R-035".to_owned(),
        suite: "TV-R",
        title: "min_pq_from in the future with no post-quantum signature".to_owned(),
        section: "2.5.8, 3.2 step 4".to_owned(),
        command: Some("mandate"),
        expectation: None,
        deferred: Some(Deferred {
            slice: "6, mandates",
            reason: "belongs to the mandate profile, which the specification lists under TV-M",
        }),
    });
}

/// A disclosure made from the JSON array `array`, with the salt and the name it says.
fn custom_disclosure(array: &Value) -> Disclosure {
    let encoded = b64(serde_json::to_string(array).expect("JSON").as_bytes());
    Disclosure {
        digest: hash_b64(encoded.as_bytes()),
        encoded,
    }
}

fn salt(bytes: usize) -> String {
    b64(&vec![7_u8; bytes])
}

/// A decision receipt of `n` that carries the disclosures of `extra` besides its own.
fn disclosed<'k>(keys: &'k Keys, n: u64, extra: &[&Disclosure]) -> Receipt<'k> {
    let mut r = decision_receipt(keys, &Spec::new(n));
    for disclosure in extra {
        r.claims["_sd"]
            .as_array_mut()
            .expect("an array")
            .push(disclosure.digest.clone().into());
        r.disclosures.push(disclosure.encoded.clone());
    }
    r
}

const DISCLOSURE_FIXTURES: [(&str, &str); 4] = [
    (
        "disclosure-digest-not-in-payload",
        "A disclosure that the receipt carries and that no digest of the payload matches. Step 8 of section 3.2 rejects it with `E_DISCLOSURE_DIGEST`.",
    ),
    (
        "disclosure-repeated",
        "A disclosure that the receipt carries twice. Each disclosure appears once, so step 8 rejects the receipt with `E_DISCLOSURE_DIGEST`.",
    ),
    (
        "disclosure-name-collision",
        "A disclosure that names `aud`, a claim that is in the clear in the payload. Step 8 rejects it with `E_DISCLOSURE_COLLISION`.",
    ),
    (
        "disclosure-short-salt",
        "A disclosure of `posture` with a salt of 64 bits. The receipt is valid and carries the warning `W_SALT_SHORT`.",
    ),
];

/// The receipts of the fixtures that show the disclosure rules of step 8, which no vector of the profile's list covers.
fn disclosure_fixture_receipts(keys: &Keys) -> Vec<Vec<u8>> {
    let posture = |bytes: usize| {
        custom_disclosure(&json!([
            salt(bytes),
            "posture",
            {"risk_state": "normal", "signals_hash": opaque("signals")}
        ]))
    };
    let stray = custom_disclosure(
        &json!([salt(16), "posture", {"risk_state": "normal", "signals_hash": opaque("other")}]),
    );
    let mut repeated = decision_receipt(keys, &Spec::new(201));
    let first = repeated.disclosures[0].clone();
    repeated.disclosures.push(first);
    let on_aud = custom_disclosure(&json!([salt(16), "aud", "urn:glemo:tenant:other"]));
    vec![
        {
            let mut r = decision_receipt(keys, &Spec::new(200));
            r.disclosures.push(stray.encoded);
            r.seal()
        },
        repeated.seal(),
        disclosed(keys, 202, &[&on_aud]).seal(),
        disclosed(keys, 203, &[&posture(8)]).seal(),
    ]
}

fn add_disclosure_fixtures(corpus: &mut Corpus, keys: &Keys) {
    let bundle = bundle(keys);
    for ((name, description), receipt) in DISCLOSURE_FIXTURES
        .iter()
        .zip(disclosure_fixture_receipts(keys))
    {
        let dir = format!("fixtures/{name}");
        corpus.insert(
            format!("{dir}/README.md"),
            format!(
                "# {name}\n\nA fixture of the disclosure rules of step 8 of the receipt verification, not a vector of the profile's list.\n\n{description}\n\n`input/receipt.json` is the receipt and `input/trust.json` is the trust bundle, anchored by `input/pin`; `input/options.json` holds the clock. `expected/report.json` is the report of the verifier.\n\nThe keys are derived from public seeds and are not production keys.\n\nLicence: CC0-1.0.\n"
            ),
        );
        let vector = fixture_vector(&receipt, &bundle);
        corpus.insert(format!("{dir}/input/receipt.json"), receipt);
        corpus.insert(format!("{dir}/input/trust.json"), bundle.bytes.clone());
        corpus.insert(format!("{dir}/input/pin"), bundle.pin.clone());
        corpus.insert(
            format!("{dir}/input/options.json"),
            Options::at(NOW).render(),
        );
        corpus.insert(
            format!("{dir}/expected/report.json"),
            report(&vector).into_bytes(),
        );
    }
}

const FIXTURE_README: &str = "# Authorization receipt with its mandate\n\nA `kind: authorization` receipt of the shape of the profile example of section 9.7.4, with the `mandate` object that R-020 leaves out. It is not a vector of the profile's list: it is the positive control of R-020, and the tests of this repository check that R-020 is this receipt minus its mandate and that this receipt passes steps 1 to 7 and has no schema finding.\n\nIn an authorization receipt `decision` has no `mode`, no signer and no signature, because the authorization service decides and the issuer is its only signer. The mandate chain, the status evidence and the facts it names are not verified by the steps this slice covers.\n\n`input/receipt.json` is the receipt and `input/trust.json` is the trust bundle, anchored by `input/pin`; `input/options.json` holds the clock and `expected/report.json` is the report of the verifier.\n\nThe keys are derived from public seeds and are not production keys.\n\nLicence: CC0-1.0.\n";

/// The authorization receipt with its mandate, which the tests use as the positive control of R-020.
fn add_authorization_fixture(corpus: &mut Corpus, keys: &Keys) {
    let dir = "fixtures/authorization-receipt-with-mandate";
    let bundle = bundle(keys);
    let receipt = authorization_receipt(keys, 20).seal();
    corpus.insert(format!("{dir}/README.md"), FIXTURE_README);
    corpus.insert(
        format!("{dir}/expected/report.json"),
        report(&fixture_vector(&receipt, &bundle)).into_bytes(),
    );
    corpus.insert(format!("{dir}/input/receipt.json"), receipt);
    corpus.insert(format!("{dir}/input/trust.json"), bundle.bytes);
    corpus.insert(format!("{dir}/input/pin"), bundle.pin);
    corpus.insert(
        format!("{dir}/input/options.json"),
        Options::at(NOW).render(),
    );
}

/// The inputs of a fixture, which is not a vector of the profile's list and has no expectation in the manifest.
fn fixture_vector(receipt: &[u8], bundle: &Bundle) -> Vector {
    Vector {
        id: "fixture",
        title: "fixture",
        section: "3.2",
        description: "",
        receipt: receipt.to_vec(),
        bundle: bundle.clone(),
        options: Options::at(NOW),
        extra: Vec::new(),
        expectation: Expectation::valid(),
    }
}

#[cfg(test)]
mod variants {
    //! Receipts that are not vectors of the profile's list: each is valid except for one thing and exercises a branch
    //! of the verifier that the vectors do not reach.

    use super::*;
    use crate::keys::Signer;
    use glemo_formats::Code;
    use glemo_verify_core::{CheckStatus, Result3};

    fn on(cx: &Ctx<'_>, receipt: Receipt<'_>) -> Vector {
        cx.vector(
            "V-000",
            "variant",
            "3.2",
            "",
            receipt.seal(),
            Expectation::valid(),
        )
    }

    fn failure(report: &Report) -> Option<(&str, Code)> {
        report
            .checks
            .iter()
            .find(|check| check.status == CheckStatus::Fail)
            .and_then(|check| Some((check.id.as_str(), check.code?)))
    }

    fn warnings(report: &Report) -> Vec<(&str, Code)> {
        report
            .checks
            .iter()
            .filter(|check| check.status == CheckStatus::Warn)
            .filter_map(|check| Some((check.id.as_str(), check.code?)))
            .collect()
    }

    fn cosigner(keys: &Keys, required: bool) -> Value {
        json!([{"alg": "ES256", "kid": keys.cosigner.kid, "role": "bank", "required": required}])
    }

    #[test]
    fn a_receipt_bound_to_a_holder_key_needs_a_key_binding_unless_the_verifier_is_the_audience() {
        let keys = Keys::new();
        let cx = Ctx {
            keys: &keys,
            base: bundle(&keys),
        };
        let mut r = cx.decision(101);
        set(&mut r.claims, "/cnf", json!({"jkt": opaque("holder key")}));
        let vector = on(&cx, r);

        let report = verify(&vector, |_| {});
        assert_eq!(failure(&report), Some(("key_binding", Code::KbRequired)));
        assert_eq!(report.result, Result3::Invalid);

        let report = verify_with(&vector, |options| options.i_am_audience = true);
        assert_eq!(report.result, Result3::Valid, "{:?}", report.checks);

        let report = verify(&vector, |inputs| inputs.kb_jwt = Some("a.b.c"));
        assert_eq!(report.result, Result3::Indeterminate);
        assert_eq!(
            report
                .checks
                .iter()
                .find(|c| c.id == "key_binding")
                .map(|c| c.status),
            Some(CheckStatus::Unsupported)
        );
    }

    fn verify_with(vector: &Vector, edit: impl FnOnce(&mut VerifyOptions)) -> Report {
        let bundle = trust_bundle(vector);
        let mut options = vector.options.verify_options();
        edit(&mut options);
        verify_receipt(&vector.receipt, &Inputs::new(&bundle), &options)
    }

    #[test]
    fn an_nbf_in_the_future_beyond_the_skew_is_fatal() {
        let keys = Keys::new();
        let cx = Ctx {
            keys: &keys,
            base: bundle(&keys),
        };
        let mut r = cx.decision(102);
        set(&mut r.claims, "/nbf", IAT + 250);
        let mut vector = on(&cx, r);
        vector.options = Options::at(IAT - 100);
        let report = verify(&vector, |_| {});
        assert_eq!(failure(&report), Some(("time", Code::TimeNbf)));
        vector.options = Options::at(IAT - 40);
        assert_eq!(verify(&vector, |_| {}).result, Result3::Valid);
    }

    #[test]
    fn a_required_cosigner_whose_signature_is_invalid_is_fatal() {
        let keys = Keys::new();
        let cx = Ctx {
            keys: &keys,
            base: bundle(&keys),
        };
        let mut r = cx.decision(103);
        set(
            &mut r.claims,
            "/sig_policy/cosigners",
            cosigner(&keys, true),
        );
        r.signatures
            .push(SigPlan::new(&keys.cosigner).with_bytes(Bytes::OverAnotherMessage));
        let report = verify(&on(&cx, r), |_| {});
        assert_eq!(failure(&report), Some(("signature.2", Code::SigInvalid)));

        let mut r = cx.decision(104);
        set(
            &mut r.claims,
            "/sig_policy/cosigners",
            cosigner(&keys, true),
        );
        r.signatures.push(SigPlan::new(&keys.cosigner));
        let report = verify(&on(&cx, r), |_| {});
        assert_eq!(report.result, Result3::Valid, "{:?}", report.checks);
        assert!(warnings(&report).is_empty());
    }

    #[test]
    fn an_optional_cosigner_that_did_not_sign_is_a_warning() {
        let keys = Keys::new();
        let cx = Ctx {
            keys: &keys,
            base: bundle(&keys),
        };
        let mut r = cx.decision(105);
        set(
            &mut r.claims,
            "/sig_policy/cosigners",
            cosigner(&keys, false),
        );
        let report = verify(&on(&cx, r), |_| {});
        assert_eq!(report.result, Result3::Valid);
        assert_eq!(warnings(&report), [("sig_policy", Code::CosignerMissing)]);
    }

    #[test]
    fn a_cosigner_key_the_bundle_does_not_list_fails_only_when_the_cosigner_is_required() {
        let keys = Keys::new();
        let cx = Ctx {
            keys: &keys,
            base: bundle(&keys),
        };
        let without_cosigner = bundle_with(&keys, BUNDLE_IAT, |p| {
            p.as_object_mut().expect("an object").remove("cosigners");
        });
        for (required, n) in [(false, 106), (true, 107)] {
            let mut r = cx.decision(n);
            set(
                &mut r.claims,
                "/sig_policy/cosigners",
                cosigner(&keys, required),
            );
            r.signatures.push(SigPlan::new(&keys.cosigner));
            let vector = on(&cx, r).with_bundle(without_cosigner.clone());
            let report = verify(&vector, |_| {});
            if required {
                assert_eq!(failure(&report), Some(("keys", Code::KeyUnknown)));
            } else {
                assert_eq!(report.result, Result3::Valid);
                assert_eq!(warnings(&report), [("signature.2", Code::CosignerInvalid)]);
            }
        }
    }

    #[test]
    fn a_declared_post_quantum_decision_signature_must_be_present() {
        let keys = Keys::new();
        let cx = Ctx {
            keys: &keys,
            base: bundle(&keys),
        };
        let mut r = cx.decision(108);
        set(
            &mut r.claims,
            "/sig_policy/decision_signer/pq_alg",
            "ML-DSA-65",
        );
        let report = verify(&on(&cx, r), |_| {});
        assert_eq!(
            failure(&report),
            Some(("decision_signer", Code::DecisionSigInvalid))
        );
    }

    #[test]
    fn the_signature_policy_demands_a_post_quantum_algorithm_from_min_pq_from() {
        let keys = Keys::new();
        let cx = Ctx {
            keys: &keys,
            base: bundle(&keys),
        };
        for (min_pq_from, post_quantum) in [("2026-11-01", true), ("2999-01-01", false)] {
            let mut r = cx.decision(109);
            set(&mut r.claims, "/sig_policy/required_algs", json!(["ES256"]));
            set(&mut r.claims, "/sig_policy/min_pq_from", min_pq_from);
            let signers = r.claims["sig_policy"]["signers"][0].clone();
            set(&mut r.claims, "/sig_policy/signers", json!([signers]));
            r.signatures.truncate(1);
            let report = verify(&on(&cx, r), |_| {});
            assert_eq!(failure(&report), Some(("sig_policy", Code::SigPolicyUnmet)));
            let detail = &report.checks.last().expect("a check").detail;
            assert_eq!(detail.contains("post-quantum"), post_quantum, "{detail}");
        }
    }

    #[test]
    fn an_issuer_verdict_needs_the_decision_in_the_issuer_scope() {
        let keys = Keys::new();
        let cx = Ctx {
            keys: &keys,
            base: bundle(&keys),
        };
        let mut r = decision_receipt(&keys, &spec(110, |s| s.mode = "issuer_verdict"));
        let scope = r.claims["sig_policy"]["issuer_scope"]
            .as_array()
            .expect("an array")
            .clone();
        let without: Vec<Value> = scope.into_iter().filter(|c| c != "decision").collect();
        set(
            &mut r.claims,
            "/sig_policy/issuer_scope",
            Value::Array(without),
        );
        let report = verify(&on(&cx, r), |_| {});
        assert_eq!(
            failure(&report),
            Some(("decision_signer", Code::IssuerScope))
        );
    }

    #[test]
    fn the_key_of_the_decision_is_held_to_its_validity_and_revocation_at_iat() {
        let keys = Keys::new();
        let cx = Ctx {
            keys: &keys,
            base: bundle(&keys),
        };
        let cases = [
            (
                "exp",
                json!(IAT - 86_400),
                Some(Code::DecisionKeyNotValidAtIat),
                IAT + 3_600,
            ),
            (
                "revoked_at",
                json!(IAT - 3_600),
                Some(Code::KeyRevoked),
                IAT + 3_600,
            ),
            ("revoked_at", json!(IAT + 86_400), None, IAT + 90_100),
        ];
        for (member, value, code, bundle_iat) in cases {
            let held = bundle_with(&keys, bundle_iat - 100, |p| {
                set(p, &format!("/deciders/0/keys/0/{member}"), value.clone());
            });
            let mut vector = on(&cx, cx.decision(111)).with_bundle(held);
            vector.options = Options::at(bundle_iat);
            let report = verify(&vector, |_| {});
            match code {
                Some(code) => assert_eq!(failure(&report), Some(("decision_signer", code))),
                None => {
                    assert_eq!(report.result, Result3::Valid, "{:?}", report.checks);
                    assert_eq!(
                        warnings(&report),
                        [("decision_signer", Code::KeyRevokedAfterIat)]
                    );
                }
            }
        }
    }

    fn cosigner_bundle(keys: &Keys, role: &str, tweak: impl FnOnce(&mut Value)) -> Bundle {
        bundle_with(keys, BUNDLE_IAT, |p| {
            p["deciders"][0]["keys"]
                .as_array_mut()
                .expect("an array")
                .retain(|entry| entry["kid"] != keys.cosigner.kid.as_str());
            let mut entry = keys.cosigner.entry(KEY_NBF, KEY_EXP);
            tweak(&mut entry);
            set(
                p,
                "/cosigners",
                json!([{"id": "cosigner-bank-a", "role": role, "keys": [entry]}]),
            );
        })
    }

    fn cosigned<'k>(cx: &Ctx<'k>, n: u64, role: &str) -> Receipt<'k> {
        let keys: &'k Keys = cx.keys;
        let mut r = decision_receipt(keys, &Spec::new(n));
        set(
            &mut r.claims,
            "/sig_policy/cosigners",
            json!([{"alg": "ES256", "kid": keys.cosigner.kid, "role": role, "required": true}]),
        );
        r.signatures.push(SigPlan::new(&keys.cosigner));
        r
    }

    #[test]
    fn a_cosigner_key_resolves_in_the_cosigner_registry_under_its_role() {
        let keys = Keys::new();
        let cx = Ctx {
            keys: &keys,
            base: bundle(&keys),
        };
        let vector =
            on(&cx, cosigned(&cx, 120, "bank")).with_bundle(cosigner_bundle(&keys, "bank", |_| {}));
        let report = verify(&vector, |_| {});
        assert_eq!(report.result, Result3::Valid, "{:?}", report.checks);
        assert!(warnings(&report).is_empty());

        let vector = on(&cx, cosigned(&cx, 121, "bank")).with_bundle(cosigner_bundle(
            &keys,
            "auditor",
            |_| {},
        ));
        let report = verify(&vector, |_| {});
        assert_eq!(failure(&report), Some(("keys", Code::KeyUnknown)));
    }

    #[test]
    fn a_decider_key_never_satisfies_a_cosigner() {
        let keys = Keys::new();
        let cx = Ctx {
            keys: &keys,
            base: bundle(&keys),
        };
        let mut r = cx.decision(122);
        set(
            &mut r.claims,
            "/sig_policy/cosigners",
            json!([{"alg": "ES256", "kid": keys.decider_alt.kid, "role": "bank", "required": true}]),
        );
        r.signatures.push(SigPlan::new(&keys.decider_alt));
        let report = verify(&on(&cx, r), |_| {});
        assert_eq!(report.result, Result3::Invalid, "{:?}", report.checks);
        assert_eq!(failure(&report), Some(("keys", Code::KeyUnknown)));
    }

    #[test]
    fn the_signature_of_the_decision_signer_is_not_a_cosignature() {
        let keys = Keys::new();
        let cx = Ctx {
            keys: &keys,
            base: bundle(&keys),
        };
        let mut r = cx.decision(123);
        set(
            &mut r.claims,
            "/sig_policy/cosigners",
            json!([{"alg": "ES256", "kid": keys.decider.kid, "role": "executor", "required": true}]),
        );
        r.signatures.push(SigPlan::new(&keys.decider));
        let report = verify(&on(&cx, r), |_| {});
        assert_eq!(report.result, Result3::Invalid, "{:?}", report.checks);
        assert_eq!(failure(&report), Some(("sig_policy", Code::SigPolicyUnmet)));
    }

    #[test]
    fn one_key_never_satisfies_two_cosigner_entries_or_a_signer() {
        let keys = Keys::new();
        let cx = Ctx {
            keys: &keys,
            base: bundle(&keys),
        };
        let mut r = cx.decision(124);
        set(
            &mut r.claims,
            "/sig_policy/cosigners",
            json!([
                {"alg": "ES256", "kid": keys.cosigner.kid, "role": "bank", "required": true},
                {"alg": "ES256", "kid": keys.cosigner.kid, "role": "auditor", "required": true}
            ]),
        );
        r.signatures.push(SigPlan::new(&keys.cosigner));
        r.signatures.push(SigPlan::new(&keys.cosigner));
        let vector = on(&cx, r).with_bundle(cosigner_bundle(&keys, "bank", |_| {}));
        let report = verify(&vector, |_| {});
        assert_eq!(report.result, Result3::Invalid, "{:?}", report.checks);
        assert_eq!(failure(&report), Some(("sig_policy", Code::SigPolicyUnmet)));

        let mut r = cx.decision(125);
        set(
            &mut r.claims,
            "/sig_policy/cosigners",
            json!([{"alg": "ES256", "kid": keys.issuer_es256.kid, "role": "bank", "required": true}]),
        );
        r.signatures.push(SigPlan::new(&keys.issuer_es256));
        let report = verify(&on(&cx, r), |_| {});
        assert_eq!(failure(&report), Some(("sig_policy", Code::SigPolicyUnmet)));
    }

    #[test]
    fn a_cosigner_signature_that_is_repeated_is_unexpected() {
        let keys = Keys::new();
        let cx = Ctx {
            keys: &keys,
            base: bundle(&keys),
        };
        let mut r = cosigned(&cx, 126, "bank");
        r.signatures.push(SigPlan::new(&keys.cosigner));
        let vector = on(&cx, r).with_bundle(cosigner_bundle(&keys, "bank", |_| {}));
        let report = verify(&vector, |_| {});
        assert_eq!(failure(&report), Some(("sig_policy", Code::SigUnexpected)));
    }

    #[test]
    fn the_issuer_scope_is_an_exact_set_without_repeats() {
        let keys = Keys::new();
        let cx = Ctx {
            keys: &keys,
            base: bundle(&keys),
        };
        let scope = |names: &[&str]| Value::Array(names.iter().map(|n| (*n).into()).collect());
        let mut r = decision_receipt(&keys, &spec(130, |s| s.mode = "issuer_verdict"));
        set(
            &mut r.claims,
            "/sig_policy/issuer_scope",
            scope(&[
                "header",
                "header",
                "evidence",
                "policy",
                "nullifiers",
                "status",
                "sub",
                "aud",
            ]),
        );
        let report = verify(&on(&cx, r), |_| {});
        assert_eq!(report.result, Result3::Invalid, "{:?}", report.checks);
        assert_eq!(
            failure(&report),
            Some(("decision_signer", Code::IssuerScope))
        );

        let mut r = cx.decision(131);
        set(
            &mut r.claims,
            "/sig_policy/issuer_scope",
            scope(&[
                "header",
                "header",
                "evidence",
                "policy",
                "nullifiers",
                "status",
                "sub",
            ]),
        );
        let report = verify(&on(&cx, r), |_| {});
        assert_eq!(report.result, Result3::Invalid, "{:?}", report.checks);
        assert_eq!(
            failure(&report),
            Some(("decision_signer", Code::IssuerScope))
        );

        let mut r = cx.decision(132);
        set(
            &mut r.claims,
            "/sig_policy/issuer_scope",
            scope(&[
                "aud",
                "sub",
                "status",
                "nullifiers",
                "policy",
                "evidence",
                "header",
            ]),
        );
        assert_eq!(verify(&on(&cx, r), |_| {}).result, Result3::Valid);
    }

    #[test]
    fn the_signatures_are_the_classical_one_first_and_ml_dsa_65_second() {
        let keys = Keys::new();
        let cx = Ctx {
            keys: &keys,
            base: bundle(&keys),
        };
        let mut r = cx.decision(133);
        set(
            &mut r.claims,
            "/sig_policy/required_algs",
            json!(["ML-DSA-65", "ES256"]),
        );
        let signers = r.claims["sig_policy"]["signers"].clone();
        set(
            &mut r.claims,
            "/sig_policy/signers",
            json!([signers[1].clone(), signers[0].clone()]),
        );
        r.signatures.swap(0, 1);
        let report = verify(&on(&cx, r), |_| {});
        assert_eq!(report.result, Result3::Invalid, "{:?}", report.checks);
        assert_eq!(failure(&report), Some(("sig_policy", Code::SigPolicyUnmet)));
    }

    #[test]
    fn an_authorization_receipt_has_no_issuer_scope_that_includes_a_decision() {
        let keys = Keys::new();
        let cx = Ctx {
            keys: &keys,
            base: bundle(&keys),
        };
        let mut r = authorization_receipt(&keys, 134);
        set(
            &mut r.claims,
            "/sig_policy/issuer_scope",
            json!(["decision"]),
        );
        let report = verify(&on(&cx, r), |_| {});
        assert_eq!(report.result, Result3::Invalid, "{:?}", report.checks);
        assert_eq!(
            failure(&report),
            Some(("decision_signer", Code::IssuerScope))
        );

        let mut r = authorization_receipt(&keys, 135);
        set(
            &mut r.claims,
            "/sig_policy/decision_signer",
            json!({"alg": "ES256", "kid": keys.decider.kid, "operator_id": "unknown-operator", "required": true}),
        );
        let report = verify(&on(&cx, r), |_| {});
        assert_eq!(failure(&report), Some(("payload", Code::Schema)));
    }

    #[test]
    fn a_key_that_is_not_yet_valid_at_iat_is_rejected_and_one_valid_from_iat_is_not() {
        let keys = Keys::new();
        let cx = Ctx {
            keys: &keys,
            base: bundle(&keys),
        };
        for (nbf, valid) in [(IAT + 1, false), (IAT, true)] {
            let issuer = bundle_with(&keys, BUNDLE_IAT, |p| {
                set(p, "/issuers/0/keys/0/nbf", nbf);
            });
            let report = verify(&on(&cx, cx.decision(140)).with_bundle(issuer), |_| {});
            if valid {
                assert_eq!(report.result, Result3::Valid, "{:?}", report.checks);
            } else {
                assert_eq!(failure(&report), Some(("keys", Code::KeyNotValidAtIat)));
            }
            let decider = bundle_with(&keys, BUNDLE_IAT, |p| {
                set(p, "/deciders/0/keys/0/nbf", nbf);
            });
            let report = verify(&on(&cx, cx.decision(141)).with_bundle(decider), |_| {});
            if valid {
                assert_eq!(report.result, Result3::Valid, "{:?}", report.checks);
            } else {
                assert_eq!(
                    failure(&report),
                    Some(("decision_signer", Code::DecisionKeyNotValidAtIat))
                );
            }
            let cosigner = cosigner_bundle(&keys, "bank", |entry| {
                entry["nbf"] = nbf.into();
            });
            let report = verify(
                &on(&cx, cosigned(&cx, 142, "bank")).with_bundle(cosigner),
                |_| {},
            );
            if valid {
                assert_eq!(report.result, Result3::Valid, "{:?}", report.checks);
            } else {
                assert_eq!(failure(&report), Some(("keys", Code::KeyNotValidAtIat)));
            }
        }
    }

    #[test]
    fn a_post_quantum_decision_signature_is_verified_whenever_it_is_present() {
        let keys = Keys::new();
        let cx = Ctx {
            keys: &keys,
            base: bundle(&keys),
        };
        let pq = Signer::ml_dsa("decider/bank-a-pq");
        let held = |keys: &Keys| {
            bundle_with(keys, BUNDLE_IAT, |p| {
                p["deciders"][0]["keys"]
                    .as_array_mut()
                    .expect("an array")
                    .push(pq.entry(KEY_NBF, KEY_EXP));
            })
        };

        let mut r = cx.decision(150);
        r.decider_pq = Some(&pq);
        set(
            &mut r.claims,
            "/sig_policy/decision_signer/pq_alg",
            "ML-DSA-65",
        );
        let report = verify(&on(&cx, r).with_bundle(held(&keys)), |_| {});
        assert_eq!(report.result, Result3::Valid, "{:?}", report.checks);

        let mut r = cx.decision(151);
        r.decider_pq = Some(&pq);
        r.decision_signature = DecisionSignature::PostQuantumOverAnotherMessage;
        let report = verify(&on(&cx, r).with_bundle(held(&keys)), |_| {});
        assert_eq!(
            failure(&report),
            Some(("decision_signer", Code::DecisionSigInvalid))
        );

        let mut r = cx.decision(152);
        r.decider_pq = Some(&pq);
        let report = verify(&on(&cx, r), |_| {});
        assert_eq!(
            failure(&report),
            Some(("decision_signer", Code::DecisionKeyUnknown))
        );
    }

    #[test]
    fn a_decision_signature_of_another_algorithm_than_the_decision_signer_declares_is_a_mismatch() {
        let keys = Keys::new();
        let cx = Ctx {
            keys: &keys,
            base: bundle(&keys),
        };
        let pq = Signer::ml_dsa("decider/bank-a-pq");
        let held = bundle_with(&keys, BUNDLE_IAT, |p| {
            p["deciders"][0]["keys"]
                .as_array_mut()
                .expect("an array")
                .push(pq.entry(KEY_NBF, KEY_EXP));
        });
        let mut r = cx.decision(153);
        r.decider = Some(&pq);
        set(&mut r.claims, "/decision/signed_by", pq.kid.clone());
        set(
            &mut r.claims,
            "/sig_policy/decision_signer/kid",
            pq.kid.clone(),
        );
        let report = verify(&on(&cx, r).with_bundle(held), |_| {});
        assert_eq!(
            failure(&report),
            Some(("decision_signer", Code::DecisionSignerMismatch))
        );
    }

    #[test]
    fn an_eddsa_signer_fails_closed_at_the_key_before_any_signature_is_verified() {
        let keys = Keys::new();
        let cx = Ctx {
            keys: &keys,
            base: bundle(&keys),
        };
        let x = b64(&[
            0x58, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66,
            0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66,
            0x66, 0x66, 0x66, 0x66,
        ]);
        let kid = b64(&Sha256::digest(
            format!(r#"{{"crv":"Ed25519","kty":"OKP","x":"{x}"}}"#).as_bytes(),
        ));
        let held = bundle_with(&keys, BUNDLE_IAT, |p| {
            let mut entry = p["issuers"][0]["keys"][0].clone();
            entry["kid"] = kid.clone().into();
            entry["alg"] = "EdDSA".into();
            entry["jwk"] = json!({"kty": "OKP", "crv": "Ed25519", "alg": "EdDSA", "x": x});
            set(p, "/issuers/0/keys/0", entry);
        });
        let mut r = cx.decision(154);
        set(
            &mut r.claims,
            "/sig_policy/required_algs",
            json!(["EdDSA", "ML-DSA-65"]),
        );
        set(
            &mut r.claims,
            "/sig_policy/signers/0",
            json!({"alg": "EdDSA", "kid": kid}),
        );
        r.signatures[0] = SigPlan::new(&keys.issuer_es256)
            .set("alg", "EdDSA")
            .set("kid", kid.clone());
        let report = verify(&on(&cx, r).with_bundle(held), |_| {});
        assert_eq!(report.result, Result3::Invalid, "{:?}", report.checks);
        assert_eq!(failure(&report), Some(("keys", Code::KeyUnknown)));
        assert!(
            report
                .checks
                .iter()
                .all(|check| !check.id.starts_with("signature."))
        );
    }

    #[test]
    fn a_disclosed_claim_that_collides_with_a_plain_claim_or_another_disclosure_is_rejected() {
        let keys = Keys::new();
        let cx = Ctx {
            keys: &keys,
            base: bundle(&keys),
        };
        let on_aud = custom_disclosure(&json!([salt(16), "aud", "urn:glemo:tenant:other"]));
        let on_sd = custom_disclosure(&json!([salt(16), "_sd", []]));
        let first = custom_disclosure(
            &json!([salt(16), "posture", {"risk_state": "normal", "signals_hash": opaque("signals")}]),
        );
        let second = custom_disclosure(
            &json!([salt(17), "posture", {"risk_state": "normal", "signals_hash": opaque("signals")}]),
        );
        for (n, extra) in [
            (160, vec![&on_aud]),
            (161, vec![&on_sd]),
            (162, vec![&first, &second]),
        ] {
            let report = verify(&on(&cx, disclosed(&keys, n, &extra)), |_| {});
            assert_eq!(report.result, Result3::Invalid, "{n}: {:?}", report.checks);
            assert_eq!(
                failure(&report),
                Some(("disclosures", Code::DisclosureCollision)),
                "{n}"
            );
        }
    }

    #[test]
    fn a_salt_below_128_bits_is_a_warning() {
        let keys = Keys::new();
        let cx = Ctx {
            keys: &keys,
            base: bundle(&keys),
        };
        let short = custom_disclosure(
            &json!([salt(8), "posture", {"risk_state": "normal", "signals_hash": opaque("signals")}]),
        );
        let report = verify(&on(&cx, disclosed(&keys, 163, &[&short])), |_| {});
        assert_eq!(report.result, Result3::Valid, "{:?}", report.checks);
        assert_eq!(warnings(&report), [("disclosures", Code::SaltShort)]);
    }

    #[test]
    fn an_element_disclosure_in_an_object_digest_is_rejected() {
        let keys = Keys::new();
        let cx = Ctx {
            keys: &keys,
            base: bundle(&keys),
        };
        let element = custom_disclosure(&json!([salt(16), "posture"]));
        let report = verify(&on(&cx, disclosed(&keys, 164, &[&element])), |_| {});
        assert_eq!(
            failure(&report),
            Some(("disclosures", Code::DisclosureDigest))
        );
        let wrong = custom_disclosure(&json!([salt(16), "posture", 1, 2]));
        let report = verify(&on(&cx, disclosed(&keys, 165, &[&wrong])), |_| {});
        assert_eq!(
            failure(&report),
            Some(("disclosures", Code::DisclosureDigest))
        );
    }

    #[test]
    fn a_disclosed_value_is_checked_with_the_validator_of_its_claim() {
        let keys = Keys::new();
        let cx = Ctx {
            keys: &keys,
            base: bundle(&keys),
        };
        let cases = [
            ("sub", json!("alice")),
            ("agent", json!({"id": "not a uri"})),
            ("delegator", json!({"type": 7})),
            ("posture", json!("calm")),
        ];
        for (n, (name, value)) in (170..).zip(cases) {
            let bad = custom_disclosure(&json!([salt(16), name, value]));
            let mut r = disclosed(&keys, n, &[]);
            if name == "sub" {
                let replaced = r.disclosures.pop().expect("the sub disclosure");
                let replaced = Value::from(hash_b64(replaced.as_bytes()));
                r.claims["_sd"]
                    .as_array_mut()
                    .expect("an array")
                    .retain(|digest| *digest != replaced);
            }
            r.claims["_sd"]
                .as_array_mut()
                .expect("an array")
                .push(bad.digest.clone().into());
            r.disclosures.push(bad.encoded.clone());
            let report = verify(&on(&cx, r), |_| {});
            assert_eq!(
                report.result,
                Result3::Invalid,
                "{name}: {:?}",
                report.checks
            );
            assert_eq!(
                failure(&report),
                Some(("disclosures", Code::Schema)),
                "{name}"
            );
        }
        let mut r = disclosed(&keys, 180, &[]);
        let mismatched = custom_disclosure(&json!([salt(16), "value", "text"]));
        r.claims["evidence"][0]["selectors"][0]["_sd"] = json!([mismatched.digest]);
        r.disclosures[0] = mismatched.encoded;
        let report = verify(&on(&cx, r), |_| {});
        assert_eq!(failure(&report), Some(("disclosures", Code::Schema)));
    }

    #[test]
    fn a_mandate_chain_and_an_agent_identity_are_not_verified_by_a_receipt_check() {
        let keys = Keys::new();
        let cx = Ctx {
            keys: &keys,
            base: bundle(&keys),
        };
        let vector = on(&cx, authorization_receipt(&keys, 112));
        let report = verify(&vector, |_| {});
        assert_eq!(report.result, Result3::Valid, "{:?}", report.checks);
        let chain: [&[u8]; 1] = [b"mandate"];
        let bundle = trust_bundle(&vector);
        let mut inputs = Inputs::new(&bundle);
        inputs.mandate_chain = &chain;
        inputs.agent_identity = Some(glemo_verify_core::AgentIdentity::Wit("a.b.c"));
        let report = verify_receipt(&vector.receipt, &inputs, &vector.options.verify_options());
        assert_eq!(report.result, Result3::Indeterminate);
        for id in ["mandate_chain", "agent_identity"] {
            let check = report.checks.iter().find(|c| c.id == id).expect("a check");
            assert_eq!(check.status, CheckStatus::Unsupported);
        }
    }
}
