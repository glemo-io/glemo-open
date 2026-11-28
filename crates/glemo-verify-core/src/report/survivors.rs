//! Tests that were added because a mutant of `cargo mutants` survived: each names the rule that the mutant dropped.

use super::*;

fn quoted(text: &str) -> String {
    let mut out = String::new();
    string(&mut out, text);
    out
}

#[test]
fn a_control_character_is_written_as_a_unicode_escape_and_a_space_is_not() {
    assert_eq!(quoted("a\u{1}b"), "\"a\\u0001b\"");
    assert_eq!(quoted("\u{1f}"), "\"\\u001f\"");
    assert_eq!(quoted("\u{0}"), "\"\\u0000\"");
    assert_eq!(quoted(" "), "\" \"");
    assert_eq!(quoted("\u{7f}"), "\"\u{7f}\"");
}

#[test]
fn the_named_escapes_are_used_where_json_has_them() {
    assert_eq!(
        quoted("\"\\\n\r\t\u{8}\u{c}"),
        "\"\\\"\\\\\\n\\r\\t\\b\\f\""
    );
}
