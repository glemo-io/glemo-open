//! The status list vectors S-001 to S-010 of profile section 6.6: what step 10 of section 3.2 does with the status list
//! token that covers a receipt.
//!
//! Every token is signed for real by the status list keys of the trust bundle, with the zlib stream of a list of
//! 262,144 entries. All ten vectors verify one receipt against one trust bundle, and each differs from S-001 in the one
//! thing its README names. The expectation of each vector is written beside it from the profile text; no verifier
//! produced it.

use crate::bundle::canonical;
use crate::corpus::Corpus;
use crate::fixtures::{IAT, Keys, NOW, Spec, decision_receipt};
use crate::keys::{Signer, b64};
use crate::manifest::{Entry, Expectation};
use crate::tv_r::{Ctx, Options, Vector, add_vector, bundle, bundle_with, set};
use base64ct::{Base64UrlUnpadded, Encoding};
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
/// The list of S-020, which the index of the receipt is beyond.
const SHORT_ENTRIES: usize = 131_072;
/// The list of S-021 is issued half an hour before the receipt.
const OLDER_IAT: u64 = IAT - 1_800;
/// The list of S-014 stays under a key that is revoked ten minutes after the list is issued.
const REVOKED_AT: u64 = LIST_IAT + 600;
/// The clock of S-023: ten minutes before the list was issued, twice the skew.
const BEFORE: u64 = LIST_IAT - 600;
/// The clock of S-007: one hour after the list expired, twelve times the skew.
const EXPIRED: u64 = LIST_EXP + TTL;

const README: &str = "# TV-S: status list vectors\n\nVectors S-001 to S-026 of the receipt profile: a receipt verified with the status list token that covers it, which step 10 of the verification algorithm of section 3.2 reads. A status list token is evidence of the state of a receipt as of its own `iat` and of nothing later, so the report of every vector that reads a state carries `status.as_of`, the `iat` of the list, and no vector says that the receipt is not revoked now.\n\nEach vector has `expected/exit_code` (the exit code of the manifest), `expected/report.json` (the report of the verifier, frozen byte for byte), `input/receipt.json` (the receipt), `input/trust.json` (the trust bundle), `input/pin` (the unpadded base64url SHA-256 of the payload of the trust bundle), `input/options.json` and the status list token: `input/status-list.json` for the JWS General form of the profile, signed with ES256 and then ML-DSA-65, and `input/status-list.jwt` for the compact JWT of draft-ietf-oauth-status-list-21, signed with ES256 only. `input/options.json` holds the clock `now` in Unix seconds, `max_skew`, `historical` (S-022 sets it) and `strict_revocation` as in the other families and, when a vector needs them, `accept_suspended` (a suspended receipt is accepted, `--accept-suspended` on the command line), `require_status` (the result is `indeterminate` when no list gives the state, `--require-status`) and `status_max_age`, in seconds (`--status-max-age`). The expected result, first fatal code, warnings and exit code of each vector are in `../MANIFEST.json`, written from the profile text.\n\nAll the vectors verify the same receipt, a `decision` receipt whose `status.status_list` names the list `https://status.glemo.io/receipts/2026-11/07` and the index 184635, against the same trust bundle, except in three vectors that have a bundle of their own: S-014, whose bundle differs from the common one only in a `revoked_at`, S-024, whose bundle adds a second `status_list_issuers` entry, and S-025, whose bundle moves the `nbf` of `status/es256`. The keys of the lists are `status/es256` and `status/ml-dsa-65` in `../keys` (S-024 is signed by the keys of that second entry), listed in the `status_list_issuers` entry whose `uri_prefix` is `https://status.glemo.io/receipts/`, derived from public seeds like every other key here and never production keys. S-001 is the list that every other vector changes in one thing: its `sub` is the URI of the receipt, its `iat` is 2026-11-01 14:00:00 UTC (1793541600), two hours after the receipt, its `exp` is 24 hours later, its `ttl` is 3600 seconds, its `bits` is 2 and its list has 262,144 entries (every list has, except the one of S-020), which the entry of the receipt reads as VALID. The clock of S-001 is half an hour after the `iat` of the list. S-002, S-003 and S-005 differ from S-001 only in the two bits of the entry of the receipt, which read INVALID, SUSPENDED and CONSUMED, and therefore in `lst` and in the signatures. S-004 is the list of S-003 verified with `accept_suspended`. S-006 is the list of S-001 at a clock two `ttl` after its `iat`, and S-007 the same list one hour after its `exp` with `require_status`. S-008 differs from S-001 only in `sub` and S-010 only in `bits`, and therefore in the signatures. S-009 is S-001 as a compact token without `sig_policy`, signed with ES256 only.\n\nS-011 to S-026 catch a verifier that is broken in one place and passes the first ten. S-011 and S-012 change one bit of the ES256 and of the ML-DSA-65 signature of S-001. S-013 is S-001 signed by the keys of the issuer of receipts, which the bundle lists but not as status keys, with a `sig_policy` that names them. S-014 is S-001 with a bundle in which the ES256 status key has a `revoked_at` after the `iat` of the list and before the clock. S-015 and S-016 are the lists of S-002 and S-005 with `accept_suspended`. S-017 is the ES256 half of S-001 written as a compact token whose payload still declares its `sig_policy`. S-018 is S-001 with `status_max_age` of 900 seconds, below the age of the list and inside its `ttl`. S-019 is the list of S-002 at the clock of S-007. S-020 is S-001 with a list of 131,072 entries, which the index of the receipt is beyond (it is the one list that does not have 262,144 entries). S-021 is a list issued half an hour before the receipt, whose entry reads INVALID, at a clock that makes it neither stale nor expired. S-022 is S-001 at the clock of S-007 in historical mode. S-023 is S-001 at a clock ten minutes before its `iat`. S-024 is S-001 signed by the keys of a second status list issuer that the bundle lists under another `uri_prefix`; the bundle differs from the common one only in that entry. S-025 is S-001 with a bundle in which the ES256 status key starts after the `iat` of the list. S-026 is a dual token whose first signature is a real ES256 signature that names the ML-DSA-65 key by its `kid`. The expected report of S-021 and S-007 carries `W_STATUS_UNKNOWN` on the skipped check `status`; the manifest leaves that code out of `warnings`, as it does everywhere.\n\nThe corpus is the only oracle that a verifier written elsewhere has: each defect in this table is caught by the vector beside it, and the table claims nothing about any other defect:\n\n| A verifier that | Fails |\n|---|---|\n| does not verify the ES256 signature of the token, and so does not apply the checks on its key | S-011, S-014, S-025, S-026 |\n| does not verify the ML-DSA-65 signature of the token | S-012 |\n| takes a key that the bundle lists for another role, such as the issuer of receipts, for a status key | S-013 |\n| takes a status key from any entry of `status_list_issuers`, and not from the one whose `uri_prefix` covers `sub` | S-024 |\n| asks whether a status key is valid now, or not at all, and not at the `iat` of the list | S-025 |\n| selects the key of a signature by its algorithm and not by its `kid` | S-026 |\n| asks only whether the key was valid at the `iat` of the list, and accepts a key that has a `revoked_at` | S-014 |\n| lets `accept_suspended` accept an INVALID entry | S-015 |\n| lets `accept_suspended` accept a CONSUMED entry | S-016 |\n| accepts the ES256 half of a dual token as a compact token | S-017 |\n| ignores `status_max_age`, or lets the `ttl` rule over it | S-018 |\n| takes an expired list that reads INVALID for no information | S-019 |\n| reads an index beyond the list as VALID | S-020 |\n| reads the entry of a list issued before the receipt | S-021 |\n| does not read an expired list in historical mode | S-022 |\n| accepts a list issued after the clock | S-023 |\n| accepts a suspension without `accept_suspended`, or never rejects INVALID or CONSUMED | S-002, S-003, S-005 |\n| does not warn of a stale list, or reads the state of an expired one in operational mode | S-006, S-007 |\n| compares `sub` loosely, reads `bits` other than 2, or does not warn of a compact token | S-008, S-010, S-009 |\n\nThe entries of the list other than the one of the receipt are not VALID. Entry j of every list reads the state (j mod 3) + 1, which is INVALID, SUSPENDED or CONSUMED in turn, so that a reader that takes the wrong index, packs the bits from the wrong end of the byte or reads another width reads another state in S-001, and in at least three of S-001, S-002, S-003 and S-005 whatever it reads. The entry is read as section 4.1 of the draft says: entry `idx` of 2 bits starts at bit `idx * 2` of the inflated bytes, counted from the least significant bit of the first byte.\n\nThe clocks are chosen so that each vector exercises its own rule and no neighbouring one: no vector is within `max_skew` of a boundary unless the boundary is its subject. The receipts expire on 2026-12-01 12:00:00 UTC and the issuer and status keys are valid from 2026-10-02 to 2027-11-01.\n\n`lst` is the base64url of a zlib stream (RFC 1950) of the packed list, compressed by `miniz_oxide` 0.9.1 at level 6. A consumer must not expect to reproduce `lst` byte for byte with another compressor, only to inflate it and read the same list; the General token is signed over the canonical (RFC 8785) payload, so its signatures depend on the bytes of `lst` too. Regenerating with this emitter gives the same bytes; `../README.md` says how to check the directory and how to regenerate it.\n\nLicence: CC0-1.0.\n";

/// The list of `entries` entries of two bits, least significant bits first, whose entry `IDX` reads `state` when the list
/// reaches it and whose entry `j` otherwise reads `(j mod 3) + 1`.
fn packed(state: u8, entries: usize) -> Vec<u8> {
    let mut bytes = vec![0_u8; entries / 4];
    for entry in 0..entries {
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
    iat: u64,
    entries: usize,
}

impl List {
    const fn new(state: u8) -> Self {
        Self {
            sub: URI,
            bits: 2,
            state,
            iat: LIST_IAT,
            entries: ENTRIES,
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

    const fn issued(mut self, iat: u64) -> Self {
        self.iat = iat;
        self
    }

    const fn with_entries(mut self, entries: usize) -> Self {
        self.entries = entries;
        self
    }

    fn claims(&self) -> Value {
        json!({
            "sub": self.sub,
            "iat": self.iat,
            "exp": self.iat + 86_400,
            "ttl": TTL,
            "status_list": {"bits": self.bits, "lst": b64(&compress_to_vec_zlib(&packed(self.state, self.entries), 6))}
        })
    }

    fn header(alg: &str, kid: &str) -> Vec<u8> {
        canonical(&json!({"alg": alg, "kid": kid, "typ": TYP}))
    }

    /// The JWS General object of the profile: the payload carries `sig_policy`, naming the two signers, and both sign.
    fn general(&self, es256: &Signer, ml_dsa: &Signer) -> Vec<u8> {
        self.general_naming([(es256, &es256.kid), (ml_dsa, &ml_dsa.kid)])
    }

    /// As [`general`](Self::general), where each signer signs under the `kid` given beside it, in the header and in
    /// `sig_policy`.
    fn general_naming(&self, signers: [(&Signer, &str); 2]) -> Vec<u8> {
        let mut claims = self.claims();
        claims["sig_policy"] = json!({"signers": [
            {"alg": signers[0].0.alg, "kid": signers[0].1},
            {"alg": signers[1].0.alg, "kid": signers[1].1}
        ]});
        let payload = b64(&canonical(&claims));
        let signatures: Vec<Value> = signers
            .into_iter()
            .map(|(signer, kid)| {
                let protected = b64(&Self::header(signer.alg, kid));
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
            b64(&Self::header(es256.alg, &es256.kid)),
            b64(&canonical(&self.claims()))
        );
        format!("{input}.{}", b64(&es256.sign(input.as_bytes()))).into_bytes()
    }
}

/// `token`, a General token, with the first bit of the signature at `index` changed.
fn with_signature_bit_flipped(token: &[u8], index: usize) -> Vec<u8> {
    let mut object: Value = serde_json::from_slice(token).expect("a General token");
    let mut signature = Base64UrlUnpadded::decode_vec(
        object["signatures"][index]["signature"]
            .as_str()
            .expect("a signature"),
    )
    .expect("canonical base64url");
    signature[0] ^= 1;
    object["signatures"][index]["signature"] = b64(&signature).into();
    serde_json::to_vec(&object).expect("serializable")
}

/// The ES256 half of `token`, a General token, written as a compact token: its first protected header, its payload,
/// which still declares `sig_policy`, and its first signature.
fn es256_half_as_compact(token: &[u8]) -> Vec<u8> {
    let object: Value = serde_json::from_slice(token).expect("a General token");
    format!(
        "{}.{}.{}",
        object["signatures"][0]["protected"]
            .as_str()
            .expect("protected"),
        object["payload"].as_str().expect("a payload"),
        object["signatures"][0]["signature"]
            .as_str()
            .expect("a signature"),
    )
    .into_bytes()
}

#[allow(clippy::too_many_lines)]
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
    let tampered = general(&List::new(0));
    v.push(
        cx.vector(
            "S-011",
            "The ES256 signature of the list is changed by one bit",
            "3.2 step 10, 5.5",
            "The token of S-001 with one bit of its ES256 signature changed: the first bit of the signature. The payload, the protected headers and the ML-DSA-65 signature are S-001's, and the ML-DSA-65 signature still verifies, so the ES256 signature is the one thing that fails. A verifier that does not check every signature of the token accepts it as S-001 and would accept a forged list. Step 10 rejects the token with `E_STATUS_TOKEN`, and no state is read.",
            receipt(),
            Expectation::invalid("E_STATUS_TOKEN"),
        )
        .at(at(FRESH))
        .with_input("status-list.json", with_signature_bit_flipped(&tampered, 0)),
    );
    v.push(
        cx.vector(
            "S-012",
            "The ML-DSA-65 signature of the list is changed by one bit",
            "3.2 step 10, 5.5",
            "The token of S-001 with one bit of its ML-DSA-65 signature changed: the first bit of the signature. The ES256 signature is S-001's and still verifies, so the ML-DSA-65 signature is the one thing that fails, and a verifier that checks only the classical signature accepts the token. Step 10 rejects it with `E_STATUS_TOKEN`.",
            receipt(),
            Expectation::invalid("E_STATUS_TOKEN"),
        )
        .at(at(FRESH))
        .with_input("status-list.json", with_signature_bit_flipped(&tampered, 1)),
    );
    v.push(
        cx.vector(
            "S-013",
            "A list signed by the keys of the issuer of receipts",
            "3.2 step 10, 3.3.2, 5.5",
            "A General token whose claims are those of S-001, except that `sig_policy` names the keys `issuer/es256` and `issuer/ml-dsa-65`, which sign it, each under its own `kid`. The trust bundle lists both keys, valid at the `iat` of the list, but as keys of the issuer of receipts and not of a status list issuer, and both signatures verify. A key signs a status list only if the `status_list_issuers` entry that covers `sub` lists it, so step 10 rejects the token with `E_STATUS_TOKEN`.",
            receipt(),
            Expectation::invalid("E_STATUS_TOKEN"),
        )
        .at(at(FRESH))
        .with_input(
            "status-list.json",
            List::new(0).general(&keys.issuer_es256, &keys.issuer_ml_dsa),
        ),
    );
    v.push(
        cx.vector(
            "S-014",
            "A list signed by a status key that is revoked after the list was issued",
            "3.2 step 10, 3.3.2, 5.5",
            "The token of S-001, with a trust bundle that differs from the common one only in that the ES256 key `status/es256` of the status list issuer has `revoked_at` 2026-11-01 14:10:00 UTC (1793542200): ten minutes after the `iat` of the list and twenty minutes before the clock. The key was valid when the list was issued, and both signatures verify. A key that has a `revoked_at` never signs a list that is accepted, so step 10 rejects the token with `E_STATUS_TOKEN`. A verifier that asks only whether the key was valid at the `iat` of the list accepts it.",
            receipt(),
            Expectation::invalid("E_STATUS_TOKEN"),
        )
        .with_bundle(bundle_with(keys, crate::tv_r::BUNDLE_IAT, |payload| {
            set(
                payload,
                "/status_list_issuers/0/keys/0/revoked_at",
                REVOKED_AT,
            );
        }))
        .at(at(FRESH))
        .with_input("status-list.json", general(&List::new(0))),
    );
    let mut accepting_invalid = at(FRESH);
    accepting_invalid.accept_suspended = true;
    v.push(
        cx.vector(
            "S-015",
            "accept_suspended does not accept an INVALID entry",
            "3.2 step 10, 3.7, 5.5",
            "The list of S-002, whose entry reads INVALID, verified with `accept_suspended`. The option accepts a suspension and nothing else, so step 10 still rejects the receipt with `E_STATUS_INVALID`.",
            receipt(),
            Expectation::invalid("E_STATUS_INVALID"),
        )
        .at(accepting_invalid.clone())
        .with_input("status-list.json", general(&List::new(1))),
    );
    v.push(
        cx.vector(
            "S-016",
            "accept_suspended does not accept a CONSUMED entry",
            "3.2 step 10, 3.7, 5.5",
            "The list of S-005, whose entry reads CONSUMED, verified with `accept_suspended`. The option accepts a suspension and nothing else, so step 10 still rejects the receipt with `E_STATUS_CONSUMED`.",
            receipt(),
            Expectation::invalid("E_STATUS_CONSUMED"),
        )
        .at(accepting_invalid)
        .with_input("status-list.json", general(&List::new(3))),
    );
    v.push(
        cx.vector(
            "S-017",
            "The ES256 half of a dual token written as a compact token",
            "3.2 step 10, 5.5",
            "The first protected header, the payload and the ES256 signature of the token of S-001, joined as a compact JWT. The ES256 signature verifies, because the signing input is the same, but the payload still declares a `sig_policy` of two signers, so the token asks for a signature that a compact token cannot carry and the ML-DSA-65 signature is gone. The profile accepts a compact token only when its payload declares no policy (S-009), so step 10 rejects it with `E_STATUS_TOKEN`.",
            receipt(),
            Expectation::invalid("E_STATUS_TOKEN"),
        )
        .at(at(FRESH))
        .with_input("status-list.jwt", es256_half_as_compact(&tampered)),
    );
    let mut capped = at(FRESH);
    capped.status_max_age = Some(900);
    v.push(
        cx.vector(
            "S-018",
            "A list older than status_max_age and inside its ttl",
            "3.2 step 10, 3.7, 5.5",
            "The token of S-001 at the clock of S-001, with `status_max_age` of 900 seconds in `input/options.json` (`--status-max-age` on the command line). The list is 1800 seconds old, so it is inside its `ttl` of 3600 and beyond the limit that the option sets, which rules over the `ttl`. The receipt is valid with the warning `W_STATUS_STALE`, and the state is still read, VALID as of the `iat` of the list.",
            receipt(),
            cx.valid().warns(&["W_STATUS_STALE"]),
        )
        .at(capped)
        .with_input("status-list.json", general(&List::new(0))),
    );
    v.push(
        cx.vector(
            "S-019",
            "An expired list that reads INVALID",
            "3.2 step 10, 3.7, 5.5",
            "The token of S-002, whose entry reads INVALID, at the clock of S-007: an hour after its `exp`, without `require_status`. An expired list says nothing of whether a receipt is valid now, but a revocation is final and the list is still authentic, so step 10 rejects the receipt with `E_STATUS_INVALID`, and the report carries `W_STATUS_STALE` for the age of the list.",
            receipt(),
            Expectation::invalid("E_STATUS_INVALID").warns(&["W_STATUS_STALE"]),
        )
        .at(at(EXPIRED))
        .with_input("status-list.json", general(&List::new(1))),
    );
    v.push(
        cx.vector(
            "S-020",
            "The index of the receipt is beyond the list",
            "3.2 step 10, 5.5",
            "As S-001, except that the list has 131,072 entries and not 262,144, so the index 184635 of the receipt is beyond its last entry. The list differs from S-001 in `lst` and in both signatures and in nothing else. No statement about the state can be made, so step 10 rejects the token with `E_STATUS_TOKEN`; a verifier that reads the missing entry as VALID accepts it.",
            receipt(),
            Expectation::invalid("E_STATUS_TOKEN"),
        )
        .at(at(FRESH))
        .with_input(
            "status-list.json",
            general(&List::new(0).with_entries(SHORT_ENTRIES)),
        ),
    );
    v.push(
        cx.vector(
            "S-021",
            "A list issued before the receipt",
            "3.2 step 10, 3.7, 5.5",
            "A list issued half an hour before the receipt, whose entry for the receipt reads INVALID, at the clock of the vectors of TV-R, two minutes after the `iat` of the receipt: the list is neither stale nor expired. It was issued before the receipt got its index, so it says nothing of the receipt, whatever the entry reads, and the state is `unknown`. The receipt is valid with no state: the check `status` is skipped with `W_STATUS_UNKNOWN`. A verifier that reads the entry rejects it.",
            receipt(),
            cx.valid(),
        )
        .at(at(NOW))
        .with_input(
            "status-list.json",
            general(&List::new(1).issued(OLDER_IAT)),
        ),
    );
    let mut historical = at(EXPIRED);
    historical.historical = true;
    v.push(
        cx.vector(
            "S-022",
            "An expired list read in historical mode",
            "3.2 step 10, 3.6, 3.7, 5.5",
            "The token of S-001 at the clock of S-007, an hour after its `exp`, with `historical` set (`--historical` on the command line). In historical mode an expired list is used as a record of its date: the state is read, VALID as of the `iat` of the list, and the report carries `W_STATUS_STALE`.",
            receipt(),
            cx.valid().warns(&["W_STATUS_STALE"]),
        )
        .at(historical)
        .with_input("status-list.json", general(&List::new(0))),
    );
    v.push(
        cx.vector(
            "S-023",
            "A list issued after the clock",
            "3.2 step 10, 5.5",
            "The token of S-001 at a clock ten minutes before its `iat`, which is twice `max_skew`. A list from the future is not evidence of anything, so step 10 rejects the token with `E_STATUS_TOKEN`.",
            receipt(),
            Expectation::invalid("E_STATUS_TOKEN"),
        )
        .at(at(BEFORE))
        .with_input("status-list.json", general(&List::new(0))),
    );
    let mandates = (
        Signer::es256("status/mandates/es256"),
        Signer::ml_dsa("status/mandates/ml-dsa-65"),
    );
    v.push(
        cx.vector(
            "S-024",
            "A list signed by the keys of another status list issuer",
            "3.2 step 10, 3.3.2, 5.5",
            "A General token whose claims are those of S-001, except that `sig_policy` names the keys `status/mandates/es256` and `status/mandates/ml-dsa-65`, which sign it under their own `kid`. The trust bundle differs from the common one only in a second `status_list_issuers` entry, with its own `iss`, the disjoint `uri_prefix` `https://status.glemo.io/mandates/` and those two keys, valid at the `iat` of the list. `sub` is the URI of the receipt, which only the first entry covers, and both signatures verify. A status list is signed by the keys of the one entry whose `uri_prefix` starts its `sub`, so step 10 rejects the token with `E_STATUS_TOKEN`: the `kid` is not a key of the status list issuer that covers the list. A verifier that takes a status key from any entry of the bundle accepts it.",
            receipt(),
            Expectation::invalid("E_STATUS_TOKEN"),
        )
        .with_bundle(bundle_with(keys, crate::tv_r::BUNDLE_IAT, |payload| {
            let entry = json!({
                "iss": "https://mandates.status.glemo.io",
                "uri_prefix": "https://status.glemo.io/mandates/",
                "keys": [
                    mandates.0.entry(crate::tv_r::KEY_NBF, crate::tv_r::KEY_EXP),
                    mandates.1.entry(crate::tv_r::KEY_NBF, crate::tv_r::KEY_EXP)
                ]
            });
            payload["status_list_issuers"]
                .as_array_mut()
                .expect("an array")
                .push(entry);
        }))
        .at(at(FRESH))
        .with_input(
            "status-list.json",
            List::new(0).general(&mandates.0, &mandates.1),
        ),
    );
    v.push(
        cx.vector(
            "S-025",
            "A list signed by a status key that was not valid at its iat",
            "3.2 step 10, 3.3.2, 5.5",
            "The token of S-001, with a trust bundle that differs from the common one only in that the ES256 key `status/es256` of the status list issuer has `nbf` 2026-11-01 14:10:00 UTC (1793542200): ten minutes after the `iat` of the list and twenty minutes before the clock, with no `revoked_at`. The key is valid at the clock but was not when the list was issued, and both signatures verify. A key signs a list only inside its window at the `iat` of the list, so step 10 rejects the token with `E_STATUS_TOKEN`. A verifier that asks only whether the key is valid now accepts it.",
            receipt(),
            Expectation::invalid("E_STATUS_TOKEN"),
        )
        .with_bundle(bundle_with(keys, crate::tv_r::BUNDLE_IAT, |payload| {
            set(payload, "/status_list_issuers/0/keys/0/nbf", REVOKED_AT);
        }))
        .at(at(FRESH))
        .with_input("status-list.json", general(&List::new(0))),
    );
    v.push(
        cx.vector(
            "S-026",
            "A signature whose kid names a key of another algorithm",
            "3.2 step 10, 5.5",
            "A General token with the claims of S-001 whose first signature is a real ES256 signature by `status/es256`, but whose `kid`, in its protected header and in `sig_policy`, is the one of the key `status/ml-dsa-65`; the second signature is the ML-DSA-65 signature of this token by `status/ml-dsa-65` (not the signature of S-001: the payload differs, so the bytes do), so both signatures name the ML-DSA-65 key. The status list issuer lists that key, valid at the `iat` of the list. The algorithm of the key is not the algorithm of the signature, so step 10 rejects the token with `E_STATUS_TOKEN`. A verifier that takes the key of a signature by its algorithm and not by its `kid` accepts it.",
            receipt(),
            Expectation::invalid("E_STATUS_TOKEN"),
        )
        .at(at(FRESH))
        .with_input(
            "status-list.json",
            List::new(0).general_naming([(&es256, &ml_dsa.kid), (&ml_dsa, &ml_dsa.kid)]),
        ),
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
