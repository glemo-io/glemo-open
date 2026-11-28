//! Strict JSON (RFC 8259) restricted as profile section 1.6 requires.

use crate::FormatError;
use alloc::collections::BTreeMap;
use alloc::string::String;
use alloc::vec::Vec;
use core::mem;

const MAX_SAFE_INTEGER: i64 = 9_007_199_254_740_991;
pub(crate) const MAX_NESTING: usize = 32;

/// An integer with absolute value below 2^53, the only numbers the receipt profile allows.
///
/// Within this range the RFC 8785 number serialization is plain decimal, so a [`Value`] can always be serialized.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Integer(i64);

impl Integer {
    /// The largest integer, 2^53 - 1.
    pub const MAX: Self = Self(MAX_SAFE_INTEGER);
    /// The smallest integer, -(2^53 - 1).
    pub const MIN: Self = Self(-MAX_SAFE_INTEGER);

    /// Wraps `n` if its absolute value is below 2^53.
    ///
    /// # Errors
    ///
    /// Returns [`FormatError::IntegerRange`] otherwise.
    pub const fn new(n: i64) -> Result<Self, FormatError> {
        if n.unsigned_abs() > MAX_SAFE_INTEGER.unsigned_abs() {
            Err(FormatError::IntegerRange)
        } else {
            Ok(Self(n))
        }
    }

    /// The wrapped integer.
    #[must_use]
    pub const fn get(self) -> i64 {
        self.0
    }
}

impl TryFrom<i64> for Integer {
    type Error = FormatError;

    fn try_from(n: i64) -> Result<Self, FormatError> {
        Self::new(n)
    }
}

impl From<i32> for Integer {
    fn from(n: i32) -> Self {
        Self(i64::from(n))
    }
}

impl From<u32> for Integer {
    fn from(n: u32) -> Self {
        Self(i64::from(n))
    }
}

/// A JSON value as the receipt profile allows it.
///
/// Numbers are integers only, and [`Integer`] cannot hold a value outside the safe range, so every `Value` has an
/// RFC 8785 serialization.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Value {
    /// `null`.
    Null,
    /// `true` or `false`.
    Bool(bool),
    /// An integer with absolute value below 2^53.
    Int(Integer),
    /// A string.
    String(String),
    /// An array.
    Array(Vec<Value>),
    /// An object with unique keys, ordered by code point.
    ///
    /// Canonical serialization re-sorts the keys by UTF-16 code units.
    Object(BTreeMap<String, Value>),
}

/// Parses `bytes` as one JSON value.
///
/// Besides RFC 8259 syntax, the whole input must be valid UTF-8 without a byte order mark, at most 32 containers
/// may be nested, object member names must be unique after unescaping, and numbers must be integers with absolute
/// value below 2^53. `-0` is not an integer.
///
/// Open containers, and values discarded on error, are kept on the heap, so the call stack `parse` uses does not grow
/// with the nesting depth. Dropping a returned [`Value`] recurses once per nesting level: in optimized builds a level
/// takes at most 68 bytes of stack on `thumbv7em-none-eabi` and 80 bytes on `x86_64`, so dropping a value at the
/// 32-container limit needs about 2.2 KB and 2.7 KB. Unoptimized builds need about ten times as much.
///
/// # Errors
///
/// Returns the error for the first violation in reading order. A member name that repeats an earlier name of the
/// same object is reported as [`FormatError::DuplicateKey`] as soon as the name is read, before its value. A number
/// is classified once its last character is read: [`FormatError::NotInteger`] if it has a fraction or an exponent
/// or is `-0`, otherwise [`FormatError::IntegerRange`] if its absolute value is 2^53 or more. Any other malformed
/// input, including nesting past the limit, is [`FormatError::Json`].
pub fn parse(bytes: &[u8]) -> Result<Value, FormatError> {
    read(bytes, true)
}

/// Whether `bytes` is one well-formed JSON text, judged by syntax alone.
///
/// The input must be valid UTF-8 without a byte order mark, and at most 32 containers may be nested, as for
/// [`parse`]. The rules that [`parse`] adds to RFC 8259 are not applied: a repeated member name, a number with a
/// fraction or an exponent and an integer of 2^53 or more are all well-formed here. Unlike [`parse`], which reports
/// the first violation of any kind, this reads the whole input, so a syntax error after such a number or name is
/// still found.
#[must_use]
pub fn is_well_formed(bytes: &[u8]) -> bool {
    read(bytes, false).is_ok()
}

fn read(bytes: &[u8], strict: bool) -> Result<Value, FormatError> {
    let text = core::str::from_utf8(bytes).map_err(|_| FormatError::Json)?;
    let mut parser = Parser {
        text,
        pos: 0,
        strict,
    };
    let mut open = Vec::new();
    let result = parser.document(&mut open);
    discard(open.into_iter().map(Open::into_value));
    let value = result?;
    parser.skip_whitespace();
    if parser.pos == parser.text.len() {
        Ok(value)
    } else {
        discard([value]);
        Err(FormatError::Json)
    }
}

fn discard(values: impl IntoIterator<Item = Value>) {
    let mut pending: Vec<Value> = values.into_iter().collect();
    while let Some(value) = pending.pop() {
        match value {
            Value::Array(items) => pending.extend(items),
            Value::Object(members) => pending.extend(members.into_values()),
            Value::Null | Value::Bool(_) | Value::Int(_) | Value::String(_) => {}
        }
    }
}

struct Parser<'a> {
    text: &'a str,
    pos: usize,
    strict: bool,
}

enum Open {
    Array(Vec<Value>),
    Object(BTreeMap<String, Value>, String),
}

impl Open {
    fn into_value(self) -> Value {
        match self {
            Self::Array(items) => Value::Array(items),
            Self::Object(members, _) => Value::Object(members),
        }
    }
}

impl Parser<'_> {
    fn peek(&self) -> Option<u8> {
        self.text.as_bytes().get(self.pos).copied()
    }

    fn eat(&mut self, byte: u8) -> bool {
        let found = self.peek() == Some(byte);
        if found {
            self.pos += 1;
        }
        found
    }

    fn expect(&mut self, byte: u8) -> Result<(), FormatError> {
        if self.eat(byte) {
            Ok(())
        } else {
            Err(FormatError::Json)
        }
    }

    fn skip_whitespace(&mut self) {
        while matches!(self.peek(), Some(b' ' | b'\t' | b'\n' | b'\r')) {
            self.pos += 1;
        }
    }

    fn document(&mut self, open: &mut Vec<Open>) -> Result<Value, FormatError> {
        loop {
            self.skip_whitespace();
            let mut value = match self.peek() {
                Some(b'[' | b'{') if open.len() == MAX_NESTING => return Err(FormatError::Json),
                Some(b'[') => {
                    self.pos += 1;
                    self.skip_whitespace();
                    if !self.eat(b']') {
                        open.push(Open::Array(Vec::new()));
                        continue;
                    }
                    Value::Array(Vec::new())
                }
                Some(b'{') => {
                    self.pos += 1;
                    self.skip_whitespace();
                    if !self.eat(b'}') {
                        let members = BTreeMap::new();
                        let name = self.member_name(&members)?;
                        open.push(Open::Object(members, name));
                        continue;
                    }
                    Value::Object(BTreeMap::new())
                }
                _ => self.scalar()?,
            };
            loop {
                self.skip_whitespace();
                let Some(container) = open.last_mut() else {
                    return Ok(value);
                };
                let closed = match container {
                    Open::Array(items) => {
                        items.push(value);
                        if self.eat(b',') {
                            None
                        } else {
                            self.expect(b']')?;
                            Some(Value::Array(mem::take(items)))
                        }
                    }
                    Open::Object(members, name) => {
                        members.insert(mem::take(name), value);
                        if self.eat(b',') {
                            self.skip_whitespace();
                            *name = self.member_name(members)?;
                            None
                        } else {
                            self.expect(b'}')?;
                            Some(Value::Object(mem::take(members)))
                        }
                    }
                };
                match closed {
                    Some(closed) => {
                        open.pop();
                        value = closed;
                    }
                    None => break,
                }
            }
        }
    }

    fn member_name(&mut self, members: &BTreeMap<String, Value>) -> Result<String, FormatError> {
        if self.peek() != Some(b'"') {
            return Err(FormatError::Json);
        }
        let name = self.string()?;
        if self.strict && members.contains_key(&name) {
            return Err(FormatError::DuplicateKey);
        }
        self.skip_whitespace();
        self.expect(b':')?;
        Ok(name)
    }

    fn scalar(&mut self) -> Result<Value, FormatError> {
        match self.peek() {
            Some(b'n') => self.literal("null", Value::Null),
            Some(b't') => self.literal("true", Value::Bool(true)),
            Some(b'f') => self.literal("false", Value::Bool(false)),
            Some(b'"') => self.string().map(Value::String),
            Some(b'-' | b'0'..=b'9') => self.number(),
            _ => Err(FormatError::Json),
        }
    }

    fn literal(&mut self, word: &str, value: Value) -> Result<Value, FormatError> {
        if self
            .text
            .get(self.pos..)
            .is_some_and(|rest| rest.starts_with(word))
        {
            self.pos += word.len();
            Ok(value)
        } else {
            Err(FormatError::Json)
        }
    }

    fn digits(&mut self) -> &str {
        let start = self.pos;
        while self.peek().is_some_and(|b| b.is_ascii_digit()) {
            self.pos += 1;
        }
        self.text.get(start..self.pos).unwrap_or_default()
    }

    fn number(&mut self) -> Result<Value, FormatError> {
        let negative = self.eat(b'-');
        let integer = self.digits();
        if integer.is_empty() || (integer.len() > 1 && integer.starts_with('0')) {
            return Err(FormatError::Json);
        }
        let mut magnitude = Some(0_u64);
        for digit in integer.bytes() {
            magnitude = magnitude
                .and_then(|m| m.checked_mul(10))
                .and_then(|m| m.checked_add(u64::from(digit - b'0')));
        }
        let mut fractional = false;
        if self.eat(b'.') {
            fractional = true;
            if self.digits().is_empty() {
                return Err(FormatError::Json);
            }
        }
        if matches!(self.peek(), Some(b'e' | b'E')) {
            self.pos += 1;
            fractional = true;
            if matches!(self.peek(), Some(b'+' | b'-')) {
                self.pos += 1;
            }
            if self.digits().is_empty() {
                return Err(FormatError::Json);
            }
        }
        if fractional || (negative && magnitude == Some(0)) {
            return self.violation(FormatError::NotInteger);
        }
        let magnitude = magnitude
            .filter(|m| *m <= MAX_SAFE_INTEGER.unsigned_abs())
            .and_then(|m| i64::try_from(m).ok());
        let Some(magnitude) = magnitude else {
            return self.violation(FormatError::IntegerRange);
        };
        Integer::new(if negative { -magnitude } else { magnitude }).map(Value::Int)
    }

    fn violation(&self, error: FormatError) -> Result<Value, FormatError> {
        if self.strict {
            Err(error)
        } else {
            Ok(Value::Null)
        }
    }

    fn string(&mut self) -> Result<String, FormatError> {
        self.expect(b'"')?;
        let mut out = String::new();
        loop {
            let start = self.pos;
            while self
                .peek()
                .is_some_and(|b| b != b'"' && b != b'\\' && b >= 0x20)
            {
                self.pos += 1;
            }
            out.push_str(self.text.get(start..self.pos).ok_or(FormatError::Json)?);
            match self.peek() {
                Some(b'"') => {
                    self.pos += 1;
                    return Ok(out);
                }
                Some(b'\\') => {
                    self.pos += 1;
                    out.push(self.escape()?);
                }
                _ => return Err(FormatError::Json),
            }
        }
    }

    fn escape(&mut self) -> Result<char, FormatError> {
        let byte = self.peek().ok_or(FormatError::Json)?;
        self.pos += 1;
        Ok(match byte {
            b'"' => '"',
            b'\\' => '\\',
            b'/' => '/',
            b'b' => '\u{8}',
            b'f' => '\u{c}',
            b'n' => '\n',
            b'r' => '\r',
            b't' => '\t',
            b'u' => {
                let unit = self.hex4()?;
                match unit {
                    0xd800..=0xdbff => {
                        self.expect(b'\\')?;
                        self.expect(b'u')?;
                        let low = self.hex4()?;
                        if !(0xdc00..=0xdfff).contains(&low) {
                            return Err(FormatError::Json);
                        }
                        let code = 0x1_0000
                            + ((u32::from(unit) - 0xd800) << 10)
                            + (u32::from(low) - 0xdc00);
                        char::from_u32(code).ok_or(FormatError::Json)?
                    }
                    0xdc00..=0xdfff => return Err(FormatError::Json),
                    _ => char::from_u32(u32::from(unit)).ok_or(FormatError::Json)?,
                }
            }
            _ => return Err(FormatError::Json),
        })
    }

    fn hex4(&mut self) -> Result<u16, FormatError> {
        let mut unit = 0_u16;
        for _ in 0..4 {
            let digit = self
                .peek()
                .and_then(|b| char::from(b).to_digit(16))
                .and_then(|d| u16::try_from(d).ok())
                .ok_or(FormatError::Json)?;
            self.pos += 1;
            unit = (unit << 4) | digit;
        }
        Ok(unit)
    }
}
