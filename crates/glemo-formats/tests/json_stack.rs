//! Nesting depth must not consume call stack: the deepest input the parser allows has to fit in a stack far smaller
//! than 127 recursive frames would need on any target, including small embedded stacks.

use glemo_formats::FormatError;
use glemo_formats::json::{self, Value};
use std::thread;

const SMALL_STACK: usize = 16 * 1024;
const MAX_NESTING: usize = 127;
const MIXED_PAIRS: usize = 63;

fn in_small_stack<T: Send + 'static>(work: impl FnOnce() -> T + Send + 'static) -> T {
    thread::Builder::new()
        .stack_size(SMALL_STACK)
        .spawn(work)
        .expect("the thread starts")
        .join()
        .expect("the parser fits in a small stack")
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

#[test]
fn parses_the_deepest_allowed_input_in_a_small_stack() {
    let results = in_small_stack(|| {
        [
            arrays(MAX_NESTING, "1"),
            arrays(MAX_NESTING, ""),
            objects(MAX_NESTING, "1"),
            objects(MAX_NESTING - 1, "[]"),
            mixed(MIXED_PAIRS, "[1]"),
        ]
        .map(|text| json::parse(text.as_bytes()))
    });
    for result in results {
        let value = result.expect("127 nested containers are allowed");
        assert_eq!(depth_of(&value), MAX_NESTING);
    }
}

#[test]
fn rejects_the_first_disallowed_depth_in_a_small_stack() {
    let results = in_small_stack(|| {
        [
            arrays(MAX_NESTING + 1, "1"),
            arrays(MAX_NESTING + 1, ""),
            objects(MAX_NESTING + 1, "1"),
            objects(MAX_NESTING, "[]"),
            mixed(MIXED_PAIRS, "[[1]]"),
            mixed(MIXED_PAIRS + 1, "1"),
        ]
        .map(|text| json::parse(text.as_bytes()))
    });
    for result in results {
        assert_eq!(result, Err(FormatError::Json));
    }
}

#[test]
fn reports_violations_at_the_deepest_level_in_a_small_stack() {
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
        .map(|(text, expected)| (json::parse(text.as_bytes()), expected))
    });
    for (result, expected) in results {
        assert_eq!(result, Err(expected));
    }
}

#[test]
fn discards_a_deep_parsed_child_on_error_in_a_small_stack() {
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
        .map(|(text, expected)| (json::parse(text.as_bytes()), expected))
    });
    for (result, expected) in results {
        assert_eq!(result, Err(expected));
    }
}
