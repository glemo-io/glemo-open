//! JSON Canonicalization Scheme (RFC 8785) for the integer-only JSON of the receipt profile.

use crate::FormatError;
use crate::json::{self, Value};
use alloc::string::ToString;
use alloc::vec::Vec;

const HEX: &[u8; 16] = b"0123456789abcdef";

/// Serializes `value` as RFC 8785 canonical JSON.
///
/// Object members are sorted by the UTF-16 code units of their names. Integers are written in plain decimal, which is
/// what the ECMAScript number serialization of RFC 8785 produces for the integers [`Integer`](crate::json::Integer)
/// can hold.
#[must_use]
pub fn to_vec(value: &Value) -> Vec<u8> {
    let mut out = Vec::new();
    write_value(&mut out, value);
    out
}

/// Parses `bytes` and checks that they already are the canonical form of what they parse to.
///
/// This is the payload check of profile section 3.2, step 3: the signed bytes must equal the canonical serialization
/// of the claims they carry.
///
/// # Errors
///
/// Returns the errors of [`json::parse`], or [`FormatError::NotCanonical`] when the bytes differ from
/// [`to_vec`] of the parsed value.
pub fn parse_canonical(bytes: &[u8]) -> Result<Value, FormatError> {
    let value = json::parse(bytes)?;
    if to_vec(&value) == bytes {
        Ok(value)
    } else {
        Err(FormatError::NotCanonical)
    }
}

fn write_value(out: &mut Vec<u8>, value: &Value) {
    match value {
        Value::Null => out.extend_from_slice(b"null"),
        Value::Bool(true) => out.extend_from_slice(b"true"),
        Value::Bool(false) => out.extend_from_slice(b"false"),
        Value::Int(n) => out.extend_from_slice(n.get().to_string().as_bytes()),
        Value::String(s) => write_string(out, s),
        Value::Array(items) => {
            out.push(b'[');
            for (index, item) in items.iter().enumerate() {
                if index > 0 {
                    out.push(b',');
                }
                write_value(out, item);
            }
            out.push(b']');
        }
        Value::Object(members) => {
            let mut sorted: Vec<_> = members.iter().collect();
            sorted.sort_unstable_by(|a, b| a.0.encode_utf16().cmp(b.0.encode_utf16()));
            out.push(b'{');
            for (index, (key, member)) in sorted.into_iter().enumerate() {
                if index > 0 {
                    out.push(b',');
                }
                write_string(out, key);
                out.push(b':');
                write_value(out, member);
            }
            out.push(b'}');
        }
    }
}

fn write_string(out: &mut Vec<u8>, text: &str) {
    out.push(b'"');
    for ch in text.chars() {
        match ch {
            '"' => out.extend_from_slice(b"\\\""),
            '\\' => out.extend_from_slice(b"\\\\"),
            '\u{8}' => out.extend_from_slice(b"\\b"),
            '\t' => out.extend_from_slice(b"\\t"),
            '\n' => out.extend_from_slice(b"\\n"),
            '\u{c}' => out.extend_from_slice(b"\\f"),
            '\r' => out.extend_from_slice(b"\\r"),
            '\0'..='\u{1f}' => {
                let code = u8::try_from(ch).unwrap_or_default();
                out.extend_from_slice(b"\\u00");
                out.push(HEX[usize::from(code >> 4)]);
                out.push(HEX[usize::from(code & 0xf)]);
            }
            _ => out.extend_from_slice(ch.encode_utf8(&mut [0; 4]).as_bytes()),
        }
    }
    out.push(b'"');
}
