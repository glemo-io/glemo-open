//! The status list vectors S-001 to S-010 of profile section 6.6: what step 10 of section 3.2 does with the status list
//! token that covers a receipt.
//!
//! Every token is signed for real by the status list keys of the trust bundle, with the zlib stream of a list of
//! 262,144 entries. All ten vectors verify one receipt against one trust bundle, and each differs from S-001 in the one
//! thing its README names. The expectation of each vector is written beside it from the profile text; no verifier
//! produced it.

use crate::bundle::canonical;
use crate::corpus::Corpus;
use crate::fixtures::{IAT, Keys, Spec, decision_receipt};
use crate::keys::{Signer, b64};
use crate::manifest::{Entry, Expectation};
use crate::tv_r::{Ctx, Options, Vector, add_vector, bundle};
use miniz_oxide::deflate::compress_to_vec_zlib;
use serde_json::{Value, json};

const ENTRIES: usize = 262_144;
/// The receipt of every vector of the family.
const RECEIPT: u64 = 402;
/// The index its `status.status_list.idx` names.
const IDX: usize = 184_233 + 402;
const URI: &str = "https://status.glemo.io/receipts/2026-11/07";
const OTHER_URI: &str = "https://status.glemo.io/receipts/2026-11/08";
const TYP: &str = "statuslist+jwt";
/// A list is issued two hours after the receipt: 2026-11-01 14:00:00 UTC.
const LIST_IAT: u64 = IAT + 7_200;
/// It lives 24 hours, the most the profile allows.
const LIST_EXP: u64 = LIST_IAT + 86_400;
const TTL: u64 = 3_600;
/// The clock of S-001: the list is half an hour old, half of its `ttl`.
const FRESH: u64 = LIST_IAT + 1_800;
/// The clock of S-006: the list is twice its `ttl` old and has a day to live.
const STALE: u64 = LIST_IAT + 2 * TTL;
/// The clock of S-007: one hour after the list expired, twelve times the skew.
const EXPIRED: u64 = LIST_EXP + TTL;

const README: &str = "# TV-S: status list vectors\n\nVectors S-001 to S-010 of the receipt profile: a receipt verified with the status list token that covers it, which step 10 of the verification algorithm of section 3.2 reads. A status list token is evidence of the state of a receipt as of its own `iat` and of nothing later, so the report of every vector that reads a state carries `status.as_of`, the `iat` of the list, and no vector says that the receipt is not revoked now.\n\nEach vector has `expected/exit_code` (the exit code of the manifest), `expected/report.json` (the report of the verifier, frozen byte for byte), `input/receipt.json` (the receipt), `input/trust.json` (the trust bundle), `input/pin` (the unpadded base64url SHA-256 of the payload of the trust bundle), `input/options.json` and the status list token: `input/status-list.json` for the JWS General form of the profile, signed with ES256 and then ML-DSA-65, and `input/status-list.jwt` for the compact JWT of draft-ietf-oauth-status-list-21, signed with ES256 only. `input/options.json` holds the clock `now` in Unix seconds, `max_skew`, `historical` and `strict_revocation` as in the other families and, when a vector needs them, `accept_suspended` (a suspended receipt is accepted, `--accept-suspended` on the command line), `require_status` (the result is `indeterminate` when no list gives the state, `--require-status`) and `status_max_age`, in seconds (`--status-max-age`). The expected result, first fatal code, warnings and exit code of each vector are in `../MANIFEST.json`, written from the profile text.\n\nAll ten vectors verify the same receipt, a `decision` receipt whose `status.status_list` names the list `https://status.glemo.io/receipts/2026-11/07` and the index 184635, against the same trust bundle. The keys of the lists are `status/es256` and `status/ml-dsa-65` in `../keys`, listed in the `status_list_issuers` entry whose `uri_prefix` is `https://status.glemo.io/receipts/`, derived from public seeds like every other key here and never production keys. S-001 is the list that every other vector changes in one thing: its `sub` is the URI of the receipt, its `iat` is 2026-11-01 14:00:00 UTC (1793541600), two hours after the receipt, its `exp` is 24 hours later, its `ttl` is 3600 seconds, its `bits` is 2 and its list has 262,144 entries, which the entry of the receipt reads as VALID. The clock of S-001 is half an hour after the `iat` of the list. S-002, S-003 and S-005 differ from S-001 only in the two bits of the entry of the receipt, which read INVALID, SUSPENDED and CONSUMED, and therefore in `lst` and in the signatures. S-004 is the list of S-003 verified with `accept_suspended`. S-006 is the list of S-001 at a clock two `ttl` after its `iat`, and S-007 the same list one hour after its `exp` with `require_status`. S-008 differs from S-001 only in `sub` and S-010 only in `bits`, and therefore in the signatures. S-009 is S-001 as a compact token without `sig_policy`, signed with ES256 only.\n\nThe entries of the list other than the one of the receipt are not VALID. Entry j of every list reads the state (j mod 3) + 1, which is INVALID, SUSPENDED or CONSUMED in turn, so that a reader that takes the wrong index, packs the bits from the wrong end of the byte or reads another width reads another state in S-001, and in at least three of S-001, S-002, S-003 and S-005 whatever it reads. The entry is read as section 4.1 of the draft says: entry `idx` of 2 bits starts at bit `idx * 2` of the inflated bytes, counted from the least significant bit of the first byte.\n\nThe clocks are chosen so that each vector exercises its own rule and no neighbouring one: no vector is within `max_skew` of a boundary unless the boundary is its subject. The receipts expire on 2026-12-01 12:00:00 UTC and the issuer and status keys are valid from 2026-10-02 to 2027-11-01.\n\n`lst` is the base64url of a zlib stream (RFC 1950) of the packed list, compressed by `miniz_oxide` 0.9.1 at level 6. A consumer must not expect to reproduce `lst` byte for byte with another compressor, only to inflate it and read the same list; the General token is signed over the canonical (RFC 8785) payload, so its signatures depend on the bytes of `lst` too. Regenerating with this emitter gives the same bytes; `../README.md` says how to check the directory and how to regenerate it.\n\nLicence: CC0-1.0.\n";

/// The list of `ENTRIES` entries of two bits, least significant bits first, whose entry `IDX` reads `state` and whose
/// entry `j` otherwise reads `(j mod 3) + 1`.
fn packed(state: u8) -> Vec<u8> {
    let mut bytes = vec![0_u8; ENTRIES / 4];
    for entry in 0..ENTRIES {
        let value = if entry == IDX {
            state
        } else {
            u8::try_from(entry % 3 + 1).expect("a state")
        };
        bytes[entry / 4] += value << ((entry % 4) * 2);
    }
    bytes
}

/// What a status list token says.
#[derive(Clone)]
struct List {
    sub: &'static str,
    bits: u64,
    state: u8,
}

impl List {
    const fn new(state: u8) -> Self {
        Self {
            sub: URI,
            bits: 2,
            state,
        }
    }

    const fn at(mut self, sub: &'static str) -> Self {
        self.sub = sub;
        self
    }

    const fn with_bits(mut self, bits: u64) -> Self {
        self.bits = bits;
        self
    }

    fn claims(&self) -> Value {
        json!({
            "sub": self.sub,
            "iat": LIST_IAT,
            "exp": LIST_EXP,
            "ttl": TTL,
            "status_list": {"bits": self.bits, "lst": b64(&compress_to_vec_zlib(&packed(self.state), 6))}
        })
    }

    fn header(signer: &Signer) -> Vec<u8> {
        canonical(&json!({"alg": signer.alg, "kid": signer.kid, "typ": TYP}))
    }

    /// The JWS General object of the profile: the payload carries `sig_policy`, naming the two signers, and both sign.
    fn general(&self, es256: &Signer, ml_dsa: &Signer) -> Vec<u8> {
        let mut claims = self.claims();
        claims["sig_policy"] = json!({"signers": [
            {"alg": es256.alg, "kid": es256.kid},
            {"alg": ml_dsa.alg, "kid": ml_dsa.kid}
        ]});
        let payload = b64(&canonical(&claims));
        let signatures: Vec<Value> = [es256, ml_dsa]
            .into_iter()
            .map(|signer| {
                let protected = b64(&Self::header(signer));
                let signature = signer.sign(format!("{protected}.{payload}").as_bytes());
                json!({"protected": protected, "signature": b64(&signature)})
            })
            .collect();
        serde_json::to_vec(&json!({"payload": payload, "signatures": signatures}))
            .expect("serializable")
    }

    /// The compact JWT of the standard, without `sig_policy`, signed with ES256.
    fn compact(&self, es256: &Signer) -> Vec<u8> {
        let input = format!(
            "{}.{}",
            b64(&Self::header(es256)),
            b64(&canonical(&self.claims()))
        );
        format!("{input}.{}", b64(&es256.sign(input.as_bytes()))).into_bytes()
    }
}

fn all(keys: &Keys) -> Vec<Vector> {
    let cx = Ctx {
        keys,
        base: bundle(keys),
    };
    let es256 = Signer::es256("status/es256");
    let ml_dsa = Signer::ml_dsa("status/ml-dsa-65");
    let receipt = || decision_receipt(keys, &Spec::new(RECEIPT)).seal();
    let general = |list: &List| list.general(&es256, &ml_dsa);
    let at = |now: u64| Options::at(now);
    let mut v = Vec::new();

    v.push(
        cx.vector(
            "S-001",
            "A fresh list that reads VALID at the index of the receipt",
            "3.2 step 10, 3.7, 5.5",
            "The receipt is verified with the status list token that covers it, in the JWS General form: signed with ES256 and then ML-DSA-65 by the keys `status/es256` and `status/ml-dsa-65`, with `sig_policy` naming both in its payload, `sub` equal to the `uri` of the receipt, an `iat` two hours after the receipt, an `exp` a day later and a `ttl` of an hour. The clock is half an hour after the `iat` of the list, so the list is fresh. Its 262,144 entries read VALID at the index of the receipt. Every check passes, and the report says which state it read and as of which date: the `iat` of the list, never the state now.",
            receipt(),
            cx.valid(),
        )
        .at(at(FRESH))
        .with_input("status-list.json", general(&List::new(0))),
    );
    v.push(
        cx.vector(
            "S-002",
            "The entry of the receipt reads INVALID",
            "3.2 step 10, 3.7, 5.5",
            "As S-001, except that the two bits of the entry of the receipt read INVALID, which is how the issuer revokes a receipt. The list differs from S-001 in those two bits, and so in `lst` and in both signatures, and in nothing else. Step 10 rejects the receipt with `E_STATUS_INVALID`; the report keeps the state and its date.",
            receipt(),
            Expectation::invalid("E_STATUS_INVALID"),
        )
        .at(at(FRESH))
        .with_input("status-list.json", general(&List::new(1))),
    );
    v.push(
        cx.vector(
            "S-003",
            "The entry of the receipt reads SUSPENDED",
            "3.2 step 10, 3.7, 5.5",
            "As S-001, except that the two bits of the entry of the receipt read SUSPENDED. The list differs from S-001 in those two bits, and so in `lst` and in both signatures, and in nothing else. A suspension is not a revocation, but a verifier that is not told to accept it rejects the receipt with `E_STATUS_SUSPENDED`.",
            receipt(),
            Expectation::invalid("E_STATUS_SUSPENDED"),
        )
        .at(at(FRESH))
        .with_input("status-list.json", general(&List::new(2))),
    );
    let mut accepting = at(FRESH);
    accepting.accept_suspended = true;
    v.push(
        cx.vector(
            "S-004",
            "A suspension that the verifier accepts",
            "3.2 step 10, 3.7, 5.5",
            "The list of S-003, verified with `accept_suspended` in `input/options.json` (`--accept-suspended` on the command line). The receipt is valid and carries the warning `W_STATUS_SUSPENDED`, and the report still says that the state is `suspended` as of the `iat` of the list.",
            receipt(),
            cx.valid().warns(&["W_STATUS_SUSPENDED"]),
        )
        .at(accepting)
        .with_input("status-list.json", general(&List::new(2))),
    );
    v.push(
        cx.vector(
            "S-005",
            "The entry of the receipt reads CONSUMED",
            "3.2 step 10, 3.7, 5.5",
            "As S-001, except that the two bits of the entry of the receipt read CONSUMED. The list differs from S-001 in those two bits, and so in `lst` and in both signatures, and in nothing else. The entry of a `decision` receipt is never consumed, so step 10 rejects the receipt with `E_STATUS_CONSUMED`.",
            receipt(),
            Expectation::invalid("E_STATUS_CONSUMED"),
        )
        .at(at(FRESH))
        .with_input("status-list.json", general(&List::new(3))),
    );
    v.push(
        cx.vector(
            "S-006",
            "A list older than its ttl",
            "3.2 step 10, 3.7, 5.5",
            "The list of S-001 at a clock two hours after its `iat`, which is twice its `ttl` of one hour and a day before its `exp`: the list is stale and has not expired. The receipt is valid with the warning `W_STATUS_STALE`, and the report still reads the state, VALID, as of the `iat` of the list.",
            receipt(),
            cx.valid().warns(&["W_STATUS_STALE"]),
        )
        .at(at(STALE))
        .with_input("status-list.json", general(&List::new(0))),
    );
    let mut requiring = at(EXPIRED);
    requiring.require_status = true;
    v.push(
        cx.vector(
            "S-007",
            "A list that has expired, with require_status",
            "3.2 step 10, 3.7, 3.8, 5.5",
            "The list of S-001 at a clock an hour after its `exp`, which is beyond `max_skew`, with `require_status` in `input/options.json` (`--require-status` on the command line). An expired list says nothing of the state now, so the verifier reads none: the state in `status` is `unknown` and has no `as_of`, the report carries `W_STATUS_STALE` and `W_STATUS_UNKNOWN`, and the result is `indeterminate` with exit code 2.",
            receipt(),
            Expectation::indeterminate()
                .asserted_by(keys.decider.kid.clone())
                .warns(&["W_STATUS_STALE"]),
        )
        .at(requiring)
        .with_input("status-list.json", general(&List::new(0))),
    );
    v.push(
        cx.vector(
            "S-008",
            "A list whose sub is another URI than the one of the receipt",
            "3.2 step 10, 5.5",
            "As S-001, except that `sub` is `https://status.glemo.io/receipts/2026-11/08`, which the same status list issuer covers, so the keys are the right ones and `sub` is the one thing that fails. The list differs from S-001 in `sub` and in both signatures and in nothing else. The `sub` of the token must equal the `uri` of the receipt, so step 10 rejects it with `E_STATUS_TOKEN`.",
            receipt(),
            Expectation::invalid("E_STATUS_TOKEN"),
        )
        .at(at(FRESH))
        .with_input("status-list.json", general(&List::new(0).at(OTHER_URI))),
    );
    v.push(
        cx.vector(
            "S-009",
            "A compact token signed with ES256 only",
            "3.2 step 10, 5.5",
            "The list of S-001 as the compact JWT of the standard: a header, a payload without `sig_policy` and one ES256 signature by `status/es256`. The profile accepts that form, which draft-ietf-oauth-status-list-21 defines, but it is not the double signature that the profile asks for, so the receipt is valid with the warning `W_STATUS_CLASSICAL_ONLY`.",
            receipt(),
            cx.valid().warns(&["W_STATUS_CLASSICAL_ONLY"]),
        )
        .at(at(FRESH))
        .with_input("status-list.jwt", List::new(0).compact(&es256)),
    );
    v.push(
        cx.vector(
            "S-010",
            "A list of one bit per entry",
            "3.2 step 10, 5.5",
            "As S-001, except that `status_list.bits` is 1 and not 2; `lst` is the list of S-001 as it is. The profile reads statuses of two bits only, because it has four states, so the token is rejected with `E_STATUS_TOKEN`. The list differs from S-001 in `bits` and in both signatures and in nothing else.",
            receipt(),
            Expectation::invalid("E_STATUS_TOKEN"),
        )
        .at(at(FRESH))
        .with_input("status-list.json", general(&List::new(0).with_bits(1))),
    );
    v
}

pub(crate) fn add(corpus: &mut Corpus, entries: &mut Vec<Entry>) {
    let keys = Keys::new();
    corpus.insert("TV-S/README.md", README);
    for vector in all(&keys) {
        add_vector(corpus, entries, "TV-S", vector);
    }
}
