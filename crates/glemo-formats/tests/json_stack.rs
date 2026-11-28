//! Everything a verifier does with untrusted JSON (parse, canonical check, serialization and drop) must fit in a
//! small fixed stack at the deepest nesting the parser allows, and serialization must not grow the stack at any depth.
//!
//! Peak stack measured by stack painting on x86_64 Linux at the 32-container limit, for 32 nested objects, the
//! costliest shape: dropping the value takes 27.3 KB unoptimized and 2.7 KB optimized (about 820 and 80 bytes per
//! level), and parsing takes 3.4 KB and 0.9 KB. Serialization and the canonical check must stay independent of depth.
//! The thread stack below is about twice the unoptimized peak, and 16 KiB, the smallest stack glibc grants a thread,
//! when optimized.

extern crate alloc;

use alloc::collections::BTreeMap;
use alloc::string::{String, ToString};
use alloc::vec::Vec;
use glemo_formats::FormatError;
use glemo_formats::jcs;
use glemo_formats::json::{self, Integer, Value};
use std::thread;

const SMALL_STACK: usize = if cfg!(debug_assertions) {
    64 * 1024
} else {
    16 * 1024
};
const MAX_NESTING: usize = 32;
const MIXED_PAIRS: usize = 16;
const CALLER_BUILT_DEPTH: usize = 10_000;

fn in_small_stack<T: Send + 'static>(work: impl FnOnce() -> T + Send + 'static) -> T {
    thread::Builder::new()
        .stack_size(SMALL_STACK)
        .spawn(work)
        .expect("the thread starts")
        .join()
        .expect("the work fits in a small stack")
}

fn arrays(depth: usize, leaf: &str) -> String {
    "[".repeat(depth) + leaf + &"]".repeat(depth)
}

fn objects(depth: usize, leaf: &str) -> String {
    "{\"a\":".repeat(depth) + leaf + &"}".repeat(depth)
}

fn mixed(pairs: usize, leaf: &str) -> String {
    "[{\"b\":".repeat(pairs) + leaf + &"}]".repeat(pairs)
}

fn depth_of(value: &Value) -> usize {
    let mut depth = 0;
    let mut current = value;
    loop {
        current = match current {
            Value::Array(items) => match items.first() {
                Some(item) => item,
                None => return depth + 1,
            },
            Value::Object(members) => match members.values().next() {
                Some(member) => member,
                None => return depth + 1,
            },
            _ => return depth,
        };
        depth += 1;
    }
}

fn dismantle(value: Value) {
    let mut pending = Vec::from([value]);
    while let Some(value) = pending.pop() {
        match value {
            Value::Array(items) => pending.extend(items),
            Value::Object(members) => pending.extend(members.into_values()),
            _ => {}
        }
    }
}

#[derive(Debug, PartialEq, Eq)]
struct Handled {
    depth: usize,
    canonical_input: bool,
    reparsed_equal: bool,
}

#[test]
fn handles_the_deepest_allowed_input_within_a_small_stack() {
    let results = in_small_stack(|| {
        [
            arrays(MAX_NESTING, "1"),
            arrays(MAX_NESTING, ""),
            objects(MAX_NESTING, "1"),
            objects(MAX_NESTING - 1, "[]"),
            objects(MAX_NESTING - 1, "{}"),
            mixed(MIXED_PAIRS, "\"x\""),
        ]
        .map(|text| {
            let value = json::parse(text.as_bytes())?;
            let depth = depth_of(&value);
            let canonical_input = jcs::parse_canonical(text.as_bytes()).as_ref() == Ok(&value);
            let bytes = jcs::to_vec(&value);
            let reparsed = jcs::parse_canonical(&bytes)?;
            let reparsed_equal = reparsed == value;
            drop(reparsed);
            drop(value);
            Ok::<_, FormatError>(Handled {
                depth,
                canonical_input,
                reparsed_equal,
            })
        })
    });
    for result in results {
        assert_eq!(
            result,
            Ok(Handled {
                depth: MAX_NESTING,
                canonical_input: true,
                reparsed_equal: true,
            })
        );
    }
}

#[test]
fn rejects_the_first_disallowed_depth_within_a_small_stack() {
    let results = in_small_stack(|| {
        [
            arrays(MAX_NESTING + 1, "1"),
            arrays(MAX_NESTING + 1, ""),
            objects(MAX_NESTING + 1, "1"),
            objects(MAX_NESTING, "[]"),
            objects(MAX_NESTING, "{}"),
            mixed(MIXED_PAIRS, "[1]"),
            mixed(MIXED_PAIRS + 1, "1"),
        ]
        .map(|text| {
            (
                json::parse(text.as_bytes()),
                jcs::parse_canonical(text.as_bytes()),
            )
        })
    });
    for result in results {
        assert_eq!(result, (Err(FormatError::Json), Err(FormatError::Json)));
    }
}

#[test]
fn reports_violations_at_the_deepest_level_within_a_small_stack() {
    let results = in_small_stack(|| {
        [
            (arrays(MAX_NESTING, "1.5"), FormatError::NotInteger),
            (
                objects(MAX_NESTING, "9007199254740992"),
                FormatError::IntegerRange,
            ),
            (
                objects(MAX_NESTING - 1, r#"{"k":1,"k":2}"#),
                FormatError::DuplicateKey,
            ),
            ("[".repeat(MAX_NESTING) + "1", FormatError::Json),
        ]
        .map(|(text, expected)| {
            (
                json::parse(text.as_bytes()),
                jcs::parse_canonical(text.as_bytes()),
                expected,
            )
        })
    });
    for (parsed, canonical, expected) in results {
        assert_eq!(parsed, Err(expected));
        assert_eq!(canonical, Err(expected));
    }
}

#[test]
fn discards_a_deep_parsed_child_on_error_within_a_small_stack() {
    let deep = arrays(MAX_NESTING - 1, "1");
    let results = in_small_stack(move || {
        [
            (format!("[{deep},"), FormatError::Json),
            (format!("[{deep}x"), FormatError::Json),
            (format!("[{deep},1.5]"), FormatError::NotInteger),
            (
                format!("{{\"a\":{deep},\"a\":1}}"),
                FormatError::DuplicateKey,
            ),
            (format!("{{\"a\":{deep},1}}"), FormatError::Json),
            (format!("{{\"a\":{deep}"), FormatError::Json),
            (arrays(MAX_NESTING, "1") + " x", FormatError::Json),
            (objects(MAX_NESTING, "1") + "{}", FormatError::Json),
        ]
        .map(|(text, expected)| {
            (
                json::parse(text.as_bytes()),
                jcs::parse_canonical(text.as_bytes()),
                expected,
            )
        })
    });
    for (parsed, canonical, expected) in results {
        assert_eq!(parsed, Err(expected));
        assert_eq!(canonical, Err(expected));
    }
}

#[test]
fn discards_a_deepest_value_with_trailing_data_within_the_smallest_thread_stack() {
    let inputs = [
        arrays(MAX_NESTING, "1") + " x",
        objects(MAX_NESTING, "1") + "{}",
        mixed(MIXED_PAIRS, "1") + "]",
    ];
    let results = thread::Builder::new()
        .stack_size(16 * 1024)
        .spawn(move || inputs.map(|text| json::parse(text.as_bytes())))
        .expect("the thread starts")
        .join()
        .expect("parsing fits in the smallest thread stack, even when it drops the value it read");
    for result in results {
        assert_eq!(result, Err(FormatError::Json));
    }
}

#[test]
fn rejects_a_non_canonical_deepest_input_within_a_small_stack() {
    let results = in_small_stack(|| {
        [
            "[".repeat(MAX_NESTING) + " 1" + &"]".repeat(MAX_NESTING),
            "{\"a\" :".repeat(MAX_NESTING) + "1" + &"}".repeat(MAX_NESTING),
            "{\"z\":1,\"a\":".repeat(MAX_NESTING) + "1" + &"}".repeat(MAX_NESTING),
        ]
        .map(|text| jcs::parse_canonical(text.as_bytes()))
    });
    for result in results {
        assert_eq!(result, Err(FormatError::NotCanonical));
    }
}

#[test]
fn serializes_a_caller_built_value_of_any_depth_within_a_small_stack() {
    let matches = in_small_stack(|| {
        let mut value = Value::Int(Integer::from(7));
        let mut opens = Vec::new();
        let mut closes = Vec::new();
        let mut array = true;
        for _ in 0..CALLER_BUILT_DEPTH {
            if array {
                value = Value::Array(Vec::from([Value::Null, value, Value::Bool(true)]));
                opens.push("[null,");
                closes.push(",true]");
            } else {
                let mut members = BTreeMap::new();
                members.insert("\u{e9}".to_string(), Value::Null);
                members.insert("b".to_string(), value);
                members.insert("a".to_string(), Value::String("\n".to_string()));
                value = Value::Object(members);
                opens.push("{\"a\":\"\\n\",\"b\":");
                closes.push(",\"\u{e9}\":null}");
            }
            array = !array;
        }
        opens.reverse();
        let expected = opens.concat() + "7" + &closes.concat();
        let matches = jcs::to_vec(&value) == expected.as_bytes();
        dismantle(value);
        matches
    });
    assert!(matches);
}
