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

pub(crate) const BUNDLE_VERSION: u64 = 17;
pub(crate) const BUNDLE_IAT: u64 = IAT - 100_000;
pub(crate) const KEY_NBF: u64 = IAT - 30 * 86_400;
pub(crate) const KEY_EXP: u64 = IAT + 365 * 86_400;

/// The inputs of a verification besides the receipt and the trust bundle.
pub(crate) struct Options {
    pub(crate) now: u64,
    pub(crate) historical: bool,
    pub(crate) strict_revocation: bool,
    pub(crate) i_am_audience: bool,
}

impl Options {
    pub(crate) const fn at(now: u64) -> Self {
        Self {
            now,
            historical: false,
            strict_revocation: false,
            i_am_audience: false,
        }
    }

    pub(crate) fn render(&self) -> String {
        let audience = if self.i_am_audience {
            "\"i_am_audience\":true,"
        } else {
            ""
        };
        format!(
            "{{\"historical\":{},{audience}\"max_skew\":300,\"now\":{},\"strict_revocation\":{}}}\n",
            self.historical, self.now, self.strict_revocation
        )
    }
}

#[derive(Clone)]
pub(crate) struct Bundle {
    pub(crate) bytes: Vec<u8>,
    pub(crate) pin: String,
}

impl Options {
    pub(crate) fn verify_options(&self) -> VerifyOptions {
        let mut options = VerifyOptions::new(self.now);
        options.historical = self.historical;
        options.strict_revocation = self.strict_revocation;
        options.i_am_audience = self.i_am_audience;
        options
    }
}

pub(crate) struct Vector {
    pub(crate) id: &'static str,
    pub(crate) title: &'static str,
    pub(crate) section: &'static str,
    pub(crate) description: &'static str,
    pub(crate) receipt: Vec<u8>,
    pub(crate) bundle: Bundle,
    pub(crate) options: Options,
    pub(crate) extra: Vec<(&'static str, Vec<u8>)>,
    pub(crate) expectation: Expectation,
}

/// The trust bundle of the vectors, with `edit` applied to its payload before it is signed and pinned.
pub(crate) fn bundle_with(keys: &Keys, iat: u64, edit: impl FnOnce(&mut Value)) -> Bundle {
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

pub(crate) fn bundle(keys: &Keys) -> Bundle {
    bundle_with(keys, BUNDLE_IAT, |_| {})
}

/// Sets the member at `pointer`, adding it to its parent object when it is not there.
pub(crate) fn set(value: &mut Value, pointer: &str, new: impl Into<Value>) {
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

pub(crate) fn remove(value: &mut Value, pointer: &str) {
    let (parent, name) = pointer.rsplit_once('/').expect("a pointer with a parent");
    value
        .pointer_mut(parent)
        .and_then(Value::as_object_mut)
        .expect("an object")
        .remove(name)
        .expect("the member exists");
}

pub(crate) fn spec(n: u64, f: impl FnOnce(&mut Spec)) -> Spec {
    let mut spec = Spec::new(n);
    f(&mut spec);
    spec
}

pub(crate) struct Ctx<'k> {
    pub(crate) keys: &'k Keys,
    pub(crate) base: Bundle,
}

impl Vector {
    pub(crate) fn with_bundle(mut self, bundle: Bundle) -> Self {
        self.bundle = bundle;
        self
    }

    pub(crate) fn at(mut self, options: Options) -> Self {
        self.options = options;
        self
    }

    pub(crate) fn with_input(mut self, name: &'static str, bytes: Vec<u8>) -> Self {
        self.extra.push((name, bytes));
        self
    }
}

impl Ctx<'_> {
    /// A vector with the standard trust bundle and the standard clock.
    pub(crate) fn vector(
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

    pub(crate) fn valid(&self) -> Expectation {
        Expectation::valid().asserted_by(self.keys.decider.kid.clone())
    }

    pub(crate) fn decision(&self, n: u64) -> Receipt<'_> {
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
            i_am_audience: false,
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
            i_am_audience: false,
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

const README: &str = "# TV-R: receipt vectors\n\nVectors R-001 to R-047 of the receipt profile, except two that this version of the verifier does not yet cover: R-030 needs a log inclusion receipt, which the transparency log provides, and R-035 belongs to the mandate profile. They are listed in `../MANIFEST.json` as deferred. The vectors here exercise steps 1 to 7 and step 15 of the verification algorithm of section 3.2. A receipt that gets past step 7 also goes through step 8, which verifies and applies its disclosures, but no vector here is built to fail step 8: the fixtures in `../fixtures` show its rules.\n\nEach vector has `expected/exit_code` (the exit code of the manifest), `expected/report.json` (the report of the verifier, frozen byte for byte) and `input/receipt.json` (the receipt), `input/trust.json` (the trust bundle), `input/pin` (the unpadded base64url SHA-256 of the payload of the trust bundle, the anchor the bundle is accepted against), `input/options.json` (the clock `now` in Unix seconds, `max_skew`, `historical` and `strict_revocation`) and, when the vector needs it, `input/prev.json` (the previous receipt). Its `README.md` says what makes the receipt differ from a valid one.\n\nEvery negative vector fails the one check that it names and is otherwise well-formed: signatures that are meant to be valid are made for real, with ES256 (RFC 6979, low `s`) and ML-DSA-65 (the deterministic variant) from the public seeds in `../keys`. The expected result, first fatal code, warnings and exit code of each vector are in `../MANIFEST.json`. The expected report of a vector, `expected/report.json`, is what the verifier of this repository reports for the vector, written by the emitter so that one command reproduces the corpus. It is checked against the manifest, not the other way round: where the two differ the manifest, which was written from the profile text, decides. A valid report lists the warnings `W_STATUS_UNKNOWN` and `W_INCLUSION_UNKNOWN` that the absence of a status list and of an inclusion receipt produces (section 3.8); the manifest leaves those two out of `warnings`, and an invalid report stops at its first failing step and does not reach them.\n\nThe issuer keys are valid from 2026-10-02 to 2027-11-01 and every receipt is issued at 2026-11-01 12:00:00 UTC; the clock of a vector is in its `input/options.json`.\n\nRegenerating gives the same bytes; `../README.md` says how to check the directory and how to regenerate it.\n\nLicence: CC0-1.0.\n";

pub(crate) fn trust_bundle(vector: &Vector) -> TrustBundle {
    let pin: [u8; 32] = Base64UrlUnpadded::decode_vec(&vector.bundle.pin)
        .ok()
        .and_then(|bytes| bytes.try_into().ok())
        .expect("a 32-byte pin");
    TrustBundle::from_anchor(&vector.bundle.bytes, &pin)
        .expect("the trust bundle of a vector matches its pin")
}

/// The report of the verifier over the inputs of `vector`.
pub(crate) fn verify(vector: &Vector, edit: impl FnOnce(&mut Inputs<'_>)) -> Report {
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
pub(crate) fn report(vector: &Vector) -> String {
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
    add_holder_bound_fixtures(corpus, &keys);
    entries.push(Entry {
        id: "R-030".to_owned(),
        suite: "TV-R",
        title: "A key revoked after iat, with an inclusion receipt that orders the receipt first".to_owned(),
        section: "3.2 step 5, 3.5".to_owned(),
        command: Some("receipt"),
        expectation: None,
        deferred: Some(Deferred {
            feature: "transparency log",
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
            feature: "mandate profile",
            reason: "belongs to the mandate profile, which the specification lists under TV-M",
        }),
    });
}

/// A disclosure made from the JSON array `array`, with the salt and the name it says.
pub(crate) fn custom_disclosure(array: &Value) -> Disclosure {
    let encoded = b64(serde_json::to_string(array).expect("JSON").as_bytes());
    Disclosure {
        digest: hash_b64(encoded.as_bytes()),
        encoded,
    }
}

pub(crate) fn salt(bytes: usize) -> String {
    b64(&vec![7_u8; bytes])
}

/// A decision receipt of `n` that carries the disclosures of `extra` besides its own.
pub(crate) fn disclosed<'k>(keys: &'k Keys, n: u64, extra: &[&Disclosure]) -> Receipt<'k> {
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

const HOLDER_BOUND_FIXTURES: [(&str, bool, &str); 2] = [
    (
        "holder-bound-receipt-without-key-binding",
        false,
        "The receipt carries `cnf`, a binding to a holder key, and no key-binding JWT is given. Step 9 of section 3.2 rejects it with `E_KB_REQUIRED` and the exit code is 1.",
    ),
    (
        "holder-bound-receipt-as-audience",
        true,
        "The same receipt, verified by the party that is its audience (`i_am_audience` in `input/options.json`, `--i-am-audience` on the command line), which needs no key binding. The receipt is valid and the exit code is 0.",
    ),
];

/// A valid receipt that carries `cnf`, verified with and without the verifier being its audience.
fn add_holder_bound_fixtures(corpus: &mut Corpus, keys: &Keys) {
    let bundle = bundle(keys);
    let mut receipt = decision_receipt(keys, &Spec::new(204));
    set(
        &mut receipt.claims,
        "/cnf",
        json!({"jkt": opaque("holder key")}),
    );
    let receipt = receipt.seal();
    for (name, audience, description) in HOLDER_BOUND_FIXTURES {
        let dir = format!("fixtures/{name}");
        let mut options = Options::at(NOW);
        options.i_am_audience = audience;
        let held = if audience {
            "the clock and `i_am_audience`"
        } else {
            "the clock"
        };
        let mut vector = fixture_vector(&receipt, &bundle);
        vector.options = options;
        let report = report(&vector);
        corpus.insert(
            format!("{dir}/README.md"),
            format!(
                "# {name}\n\nA fixture of the key binding rule of step 9 of the receipt verification, not a vector of the profile's list.\n\n{description}\n\n`input/receipt.json` is the receipt and `input/trust.json` is the trust bundle, anchored by `input/pin`; `input/options.json` holds {held}. `expected/report.json` is the report of the verifier and `expected/exit_code` its exit code.\n\nThe keys are derived from public seeds and are not production keys.\n\nLicence: CC0-1.0.\n"
            ),
        );
        corpus.insert(
            format!("{dir}/expected/exit_code"),
            format!("{}\n", verify(&vector, |_| {}).exit_code()),
        );
        corpus.insert(format!("{dir}/expected/report.json"), report.into_bytes());
        corpus.insert(format!("{dir}/input/receipt.json"), receipt.clone());
        corpus.insert(format!("{dir}/input/trust.json"), bundle.bytes.clone());
        corpus.insert(format!("{dir}/input/pin"), bundle.pin.clone());
        corpus.insert(format!("{dir}/input/options.json"), vector.options.render());
    }
}

const FIXTURE_README: &str = "# Authorization receipt with its mandate\n\nA `kind: authorization` receipt of the shape of the profile example of section 9.7.4, with the `mandate` object that R-020 leaves out. It is not a vector of the profile's list: it is the positive control of R-020, and the tests of this repository check that R-020 is this receipt minus its mandate and that this receipt passes steps 1 to 7 and has no schema finding.\n\nIn an authorization receipt `decision` has no `mode`, no signer and no signature, because the authorization service decides and the issuer is its only signer. The mandate chain, the status evidence and the facts it names are not yet covered by this version of the verifier.\n\n`input/receipt.json` is the receipt and `input/trust.json` is the trust bundle, anchored by `input/pin`; `input/options.json` holds the clock and `expected/report.json` is the report of the verifier.\n\nThe keys are derived from public seeds and are not production keys.\n\nLicence: CC0-1.0.\n";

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
