//! JSON Canonicalization Scheme (RFC 8785) for the integer-only JSON of the receipt profile.

use crate::FormatError;
use crate::json::{self, Value};
use alloc::string::{String, ToString};
use alloc::vec::{self, Vec};
use core::{mem, slice};

const HEX: &[u8; 16] = b"0123456789abcdef";

/// Serializes `value` as RFC 8785 canonical JSON.
///
/// Object members are sorted by the UTF-16 code units of their names. Integers are written in plain decimal, which is
/// what the ECMAScript number serialization of RFC 8785 produces for the integers [`Integer`](crate::json::Integer)
/// can hold.
///
/// Open containers are kept on the heap, so the call stack used does not grow with the nesting depth of `value`.
#[must_use]
pub fn to_vec(value: &Value) -> Vec<u8> {
    let mut out = Vec::new();
    let mut open: Vec<Open<'_>> = Vec::new();
    let mut next = Some(value);
    loop {
        if let Some(container) = next.and_then(|value| begin(&mut out, value)) {
            open.push(container);
        }
        let Some(container) = open.last_mut() else {
            return out;
        };
        next = container.next_child(&mut out);
        if next.is_none() {
            out.push(container.closer);
            open.pop();
        }
    }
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

struct Open<'a> {
    first: bool,
    closer: u8,
    children: Children<'a>,
}

enum Children<'a> {
    Array(slice::Iter<'a, Value>),
    Object(vec::IntoIter<(&'a String, &'a Value)>),
}

impl<'a> Open<'a> {
    fn next_child(&mut self, out: &mut Vec<u8>) -> Option<&'a Value> {
        let (name, child) = match &mut self.children {
            Children::Array(items) => (None, items.next()?),
            Children::Object(members) => {
                let (name, member) = members.next()?;
                (Some(name), member)
            }
        };
        if !mem::replace(&mut self.first, false) {
            out.push(b',');
        }
        if let Some(name) = name {
            write_string(out, name);
            out.push(b':');
        }
        Some(child)
    }
}

fn begin<'a>(out: &mut Vec<u8>, value: &'a Value) -> Option<Open<'a>> {
    let (opener, closer, children) = match value {
        Value::Null => {
            out.extend_from_slice(b"null");
            return None;
        }
        Value::Bool(true) => {
            out.extend_from_slice(b"true");
            return None;
        }
        Value::Bool(false) => {
            out.extend_from_slice(b"false");
            return None;
        }
        Value::Int(n) => {
            out.extend_from_slice(n.get().to_string().as_bytes());
            return None;
        }
        Value::String(s) => {
            write_string(out, s);
            return None;
        }
        Value::Array(items) => (b'[', b']', Children::Array(items.iter())),
        Value::Object(members) => {
            let mut sorted: Vec<_> = members.iter().collect();
            sorted.sort_unstable_by(|a, b| a.0.encode_utf16().cmp(b.0.encode_utf16()));
            (b'{', b'}', Children::Object(sorted.into_iter()))
        }
    };
    out.push(opener);
    Some(Open {
        first: true,
        closer,
        children,
    })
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
