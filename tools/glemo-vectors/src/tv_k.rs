//! The conformance vectors K-001 to K-007 of profile section 6.6: the acceptance of a trust bundle against the bundle
//! already held, with real ES256 and ML-DSA-65 signatures from the fixed public seeds.

use crate::bundle::{LIFETIME, Roots, Sig, TYP, envelope, payload, payload_hash, signed};
use crate::corpus::Corpus;
use crate::keys::b64;
use crate::manifest::{Entry, Expectation};
use serde_json::Value;
use sha2::{Digest, Sha256};

const CURRENT_VERSION: u64 = 17;
const CURRENT_IAT: u64 = 1_793_000_000;
const CANDIDATE_IAT: u64 = 1_795_000_000;
const NOW: u64 = 1_795_700_000;

enum Expected {
    Accepted {
        payload_hash: String,
        warnings: &'static [&'static str],
    },
    Rejected {
        code: &'static str,
    },
}

struct Vector {
    id: &'static str,
    title: &'static str,
    reference: &'static str,
    current: Vec<u8>,
    pin: String,
    candidate: Vec<u8>,
    now: u64,
    historical: bool,
    expected: Expected,
}

fn candidate_payload(version: u64) -> Value {
    payload(version, CANDIDATE_IAT, &Roots::new("a"))
}

fn base(id: &'static str, title: &'static str, reference: &'static str) -> Vector {
    let roots = Roots::new("a");
    let held = payload(CURRENT_VERSION, CURRENT_IAT, &roots);
    let current = signed(&held, &roots);
    let payload = candidate_payload(CURRENT_VERSION + 1);
    Vector {
        id,
        title,
        reference,
        current,
        pin: b64(&payload_hash(&held)),
        candidate: signed(&payload, &roots),
        now: NOW,
        historical: false,
        expected: Expected::Accepted {
            payload_hash: b64(&payload_hash(&payload)),
            warnings: &[],
        },
    }
}

fn rejected(mut vector: Vector, code: &'static str) -> Vector {
    vector.expected = Expected::Rejected { code };
    vector
}

fn all() -> Vec<Vector> {
    let roots = Roots::new("a");
    let next = candidate_payload(CURRENT_VERSION + 1);

    let k001 = base(
        "K-001",
        "A valid bundle",
        "Section 3.3.2: version 18 is signed by both root keys of the held bundle, is not expired and lasts 90 days.",
    );

    let outsiders = Roots::new("outsider");
    let mut k002 = base(
        "K-002",
        "A bundle signed by keys that are not root keys",
        "Section 3.3.2 rule (a): the candidate carries a valid ES256 and a valid ML-DSA-65 signature, but the keys are not in the root_keys of the held bundle.",
    );
    k002.candidate = signed(&next, &outsiders);
    let k002 = rejected(k002, "E_KEY_UNKNOWN");

    let mut k003 = base(
        "K-003",
        "A bundle with a lower version",
        "Section 3.3.2 rule (b): version 16 does not exceed the held version 17.",
    );
    k003.candidate = signed(&candidate_payload(CURRENT_VERSION - 1), &roots);
    let k003 = rejected(k003, "E_REPLAY");

    let expired_now = CANDIDATE_IAT + LIFETIME + 86_400;
    let mut k004 = base(
        "K-004",
        "An expired bundle in operational mode",
        "Section 3.3.2 rule (c) and section 3.6: one day after exp the bundle is rejected in operational mode.",
    );
    k004.now = expired_now;
    let k004 = rejected(k004, "E_TIME_EXP");

    let mut k005 = base(
        "K-005",
        "An expired bundle in historical mode",
        "Section 3.3.2 and section 3.6: the same bundle one day after exp is accepted in historical mode with W_BUNDLE_EXPIRED.",
    );
    k005.now = expired_now;
    k005.historical = true;
    k005.expected = Expected::Accepted {
        payload_hash: b64(&payload_hash(&next)),
        warnings: &["W_BUNDLE_EXPIRED"],
    };

    let mut k006 = base(
        "K-006",
        "A key whose alg differs from the header",
        "Section 3.1.2: the second signature names the ES256 root key under alg ML-DSA-65, and a verifier must not derive the algorithm from the key.",
    );
    k006.candidate = envelope(
        &next,
        &[
            Sig::honest(&roots.es256),
            Sig {
                alg: "ML-DSA-65".into(),
                kid: roots.es256.kid.clone(),
                typ: TYP.into(),
                signer: &roots.ml_dsa,
            },
        ],
    );
    let k006 = rejected(k006, "E_ALG_MISMATCH");

    let mut forged = next.clone();
    forged["issuers"][0]["keys"][0]["kid"] = b64(&Sha256::digest(b"not a thumbprint")).into();
    let mut k007 = base(
        "K-007",
        "A kid that is not the thumbprint of its key",
        "Section 1.6 item 7: the first issuer key is listed under a kid that is not the RFC 7638 thumbprint of its jwk.",
    );
    k007.candidate = signed(&forged, &roots);
    let k007 = rejected(k007, "E_KEY_UNKNOWN");

    vec![k001, k002, k003, k004, k005, k006, k007]
}

const README: &str = "# TV-K: trust bundle vectors\n\nVectors K-001 to K-007 exercise the acceptance of a trust bundle against the bundle already held. Each vector has `input/current.json` (the held bundle), `input/pin` (the SHA-256 of its payload, the anchor it was accepted against), `input/candidate.json` (the bundle to verify), `input/options.json` (the clock `now` in Unix seconds and the `historical` mode), `expected/` and a `README.md`, and an entry in `../MANIFEST.json`. Every vector carries `expected/exit_code`: 0 for an accepted candidate, which also carries `expected/payload_hash` and, when it raises one, `expected/warnings`, and 4 for a rejected candidate, which carries `expected/error` with the profile error code.\n\nThe keys are derived from public seeds and are not production keys; `../keys` publishes them. Regenerating from the same seeds gives the same bytes; `../README.md` says how to check the directory and how to regenerate it.\n\nLicence: CC0-1.0.\n";

impl Vector {
    fn readme(&self) -> String {
        let outcome = match &self.expected {
            Expected::Accepted { warnings: [], .. } => {
                "The candidate is accepted: `expected/exit_code` is 0 and `expected/payload_hash` is the unpadded base64url SHA-256 of its payload, which is the hash of a `key:bundle` leaf.".to_owned()
            }
            Expected::Accepted { .. } => {
                "The candidate is accepted with the warning in `expected/warnings`: `expected/exit_code` is 0 and `expected/payload_hash` is the unpadded base64url SHA-256 of its payload.".to_owned()
            }
            Expected::Rejected { code } => format!(
                "The candidate is rejected with `{code}`: `expected/error` holds the code and `expected/exit_code` is 4, the exit code of a trust error."
            ),
        };
        format!(
            "# {}: {}\n\nProfile reference: {}\n\n`input/current.json` is the bundle already held and `input/pin` is the unpadded base64url SHA-256 of its payload, the anchor it was accepted against. `input/candidate.json` is the bundle to verify with the clock and mode of `input/options.json`.\n\n{}\n\nThe keys are derived from public seeds and are not production keys.\n\nLicence: CC0-1.0.\n",
            self.id, self.title, self.reference, outcome
        )
    }
}

pub(crate) fn add(corpus: &mut Corpus, entries: &mut Vec<Entry>) {
    corpus.insert("TV-K/README.md", README);
    for vector in all() {
        let id = vector.id;
        corpus.insert(format!("TV-K/{id}/README.md"), vector.readme());
        corpus.insert(
            format!("TV-K/{id}/input/current.json"),
            vector.current.clone(),
        );
        corpus.insert(format!("TV-K/{id}/input/pin"), vector.pin.clone());
        corpus.insert(
            format!("TV-K/{id}/input/candidate.json"),
            vector.candidate.clone(),
        );
        corpus.insert(
            format!("TV-K/{id}/input/options.json"),
            format!(
                "{{\"historical\":{},\"now\":{}}}\n",
                vector.historical, vector.now
            ),
        );
        let expectation = match &vector.expected {
            Expected::Accepted {
                payload_hash,
                warnings,
            } => {
                corpus.insert(format!("TV-K/{id}/expected/exit_code"), "0\n");
                corpus.insert(
                    format!("TV-K/{id}/expected/payload_hash"),
                    format!("{payload_hash}\n"),
                );
                if !warnings.is_empty() {
                    corpus.insert(
                        format!("TV-K/{id}/expected/warnings"),
                        format!("{}\n", warnings.join("\n")),
                    );
                }
                Expectation::valid().warns(warnings)
            }
            Expected::Rejected { code } => {
                corpus.insert(format!("TV-K/{id}/expected/exit_code"), "4\n");
                corpus.insert(format!("TV-K/{id}/expected/error"), format!("{code}\n"));
                Expectation::trust_error(code)
            }
        };
        entries.push(Entry {
            id: id.to_owned(),
            suite: "TV-K",
            title: vector.title.to_owned(),
            section: "3.3.2".to_owned(),
            command: Some("trust update"),
            expectation: Some(expectation),
            deferred: None,
        });
    }
}
