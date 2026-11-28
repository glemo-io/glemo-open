//! The canonicalization vectors C-001 to C-005 of profile section 6.6.
//!
//! The payloads and the canonical bytes are written out here, not computed: the canonical form of C-001 and C-002 is
//! what RFC 8785 gives for them and two independent JCS implementations agree on it in the tests of `glemo-formats`.

use crate::corpus::Corpus;
use crate::manifest::{Entry, Expectation};

struct Vector {
    id: &'static str,
    title: &'static str,
    readme: &'static str,
    payload: &'static str,
    outcome: Outcome,
}

enum Outcome {
    Canonical(&'static str),
    Rejected(&'static str),
}

const VECTORS: [Vector; 5] = [
    Vector {
        id: "C-001",
        title: "JCS key order by UTF-16 code units",
        readme: "# C-001: JCS key order by UTF-16 code units\n\nProfile reference: section 1.6 (serialization conventions) and section 3.2 step 3 (payload check).\n\nKeys include an emoji (U+1F600, two UTF-16 code units D83D DE00), U+FB33, a C1 control, precomposed and decomposed e with acute accent, a carriage return and a digit. UTF-16 order puts the emoji before U+FB33 and U+20AC after U+00F6, while UTF-8 or code point order would put the emoji last. Decomposed and precomposed keys are distinct and neither is normalized.\n\n`expected/canonical.json` holds the exact RFC 8785 bytes of `input/payload.json`.\n\nLicence: CC0-1.0.\n",
        payload: "{\"\\u20ac\":\"Euro Sign\",\"\\r\":\"Carriage Return\",\"\\ufb33\":\"Hebrew Letter Dalet With Dagesh\",\"1\":\"One\",\"\\ud83d\\ude00\":\"Grinning Face\",\"\\u0080\":\"Control\",\"\\u00f6\":\"Latin Small Letter O With Diaeresis\",\"e\\u0301\":\"e followed by combining acute accent\",\"\\u00e9\":\"precomposed e with acute accent\"}",
        outcome: Outcome::Canonical(
            "{\"\\r\":\"Carriage Return\",\"1\":\"One\",\"e\u{301}\":\"e followed by combining acute accent\",\"\u{80}\":\"Control\",\"\u{e9}\":\"precomposed e with acute accent\",\"\u{f6}\":\"Latin Small Letter O With Diaeresis\",\"\u{20ac}\":\"Euro Sign\",\"\u{1f600}\":\"Grinning Face\",\"\u{fb33}\":\"Hebrew Letter Dalet With Dagesh\"}",
        ),
    },
    Vector {
        id: "C-002",
        title: "Integers at the range limits are accepted",
        readme: "# C-002: Integers at the range limits are accepted\n\nProfile reference: section 1.6 (serialization conventions) and section 3.2 step 3 (payload check).\n\nThe payload carries -(2^53 - 1), 2^53 - 1 and 0. Profile section 1.6 allows every integer with absolute value below 2^53.\n\n`expected/canonical.json` holds the exact RFC 8785 bytes of `input/payload.json`.\n\nLicence: CC0-1.0.\n",
        payload: "{\"min\":-9007199254740991,\"max\":9007199254740991,\"zero\":0}",
        outcome: Outcome::Canonical(
            "{\"max\":9007199254740991,\"min\":-9007199254740991,\"zero\":0}",
        ),
    },
    Vector {
        id: "C-003",
        title: "Integer 2^53 is rejected",
        readme: "# C-003: Integer 2^53 is rejected\n\nProfile reference: section 1.6 (serialization conventions) and section 3.2 step 3 (payload check).\n\nThe payload carries 9007199254740992, the first integer that does not satisfy |n| < 2^53.\n\n`expected/error` holds the profile error code: `E_CANON`.\n\nLicence: CC0-1.0.\n",
        payload: "{\"amount\":9007199254740992}",
        outcome: Outcome::Rejected("E_CANON"),
    },
    Vector {
        id: "C-004",
        title: "A float is rejected",
        readme: "# C-004: A float is rejected\n\nProfile reference: section 1.6 (serialization conventions) and section 3.2 step 3 (payload check).\n\nThe payload carries 1.5. The profile has no floating point numbers in any artifact.\n\n`expected/error` holds the profile error code: `E_CANON`.\n\nLicence: CC0-1.0.\n",
        payload: "{\"amount\":1.5}",
        outcome: Outcome::Rejected("E_CANON"),
    },
    Vector {
        id: "C-005",
        title: "A payload that is not the canonical form is rejected",
        readme: "# C-005: A payload that is not the canonical form is rejected\n\nProfile reference: section 1.6 (serialization conventions) and section 3.2 step 3 (payload check).\n\nThe payload has whitespace and its keys are not sorted. It parses to a valid object, but its bytes differ from the RFC 8785 serialization of that object.\n\n`expected/error` holds the profile error code: `E_CANON`.\n\nLicence: CC0-1.0.\n",
        payload: "{ \"b\": 1,\n  \"a\": 2 }\n",
        outcome: Outcome::Rejected("E_CANON"),
    },
];

const README: &str = "# TV-C: canonicalization vectors\n\nVectors C-001 to C-005 exercise strict JSON parsing and RFC 8785 canonicalization. Each vector has `input/payload.json`, `expected/` and a `README.md`, and an entry in `../MANIFEST.json`. Accepted payloads carry `expected/canonical.json`; rejected payloads carry `expected/error` with the profile error code.\n\nThe vectors test the canonicalization functions, not a command, so their manifest entries have no exit code.\n\n`cargo run -p glemo-vectors -- generate --out vectors` rewrites the directory.\n\nLicence: CC0-1.0.\n";

pub(crate) fn add(corpus: &mut Corpus, entries: &mut Vec<Entry>) {
    corpus.insert("TV-C/README.md", README);
    for vector in VECTORS {
        let id = vector.id;
        corpus.insert(format!("TV-C/{id}/README.md"), vector.readme);
        corpus.insert(format!("TV-C/{id}/input/payload.json"), vector.payload);
        let expectation = match vector.outcome {
            Outcome::Canonical(canonical) => {
                corpus.insert(format!("TV-C/{id}/expected/canonical.json"), canonical);
                Expectation::valid()
            }
            Outcome::Rejected(code) => {
                corpus.insert(format!("TV-C/{id}/expected/error"), format!("{code}\n"));
                Expectation::invalid(code)
            }
        };
        entries.push(Entry {
            id: id.to_owned(),
            suite: "TV-C",
            title: vector.title.to_owned(),
            section: "1.6, 3.2 step 3".to_owned(),
            command: None,
            expectation: Some(expectation.without_exit_code()),
            deferred: None,
        });
    }
}
