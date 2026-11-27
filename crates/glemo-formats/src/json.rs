//! Strict JSON (RFC 8259) restricted as profile section 1.6 requires.

use crate::FormatError;
use alloc::collections::BTreeMap;
use alloc::string::String;
use alloc::vec::Vec;
use core::cell::Cell;
use core::fmt;
use serde::de::{self, DeserializeSeed, Deserializer, MapAccess, SeqAccess, Visitor};

const MAX_SAFE_INTEGER: i64 = 9_007_199_254_740_991;

/// A JSON value as the receipt profile allows it.
///
/// Numbers are integers only. [`parse`] never yields an [`Int`](Value::Int) outside `-(2^53 - 1)..=2^53 - 1`, and
/// [`jcs::to_vec`](crate::jcs::to_vec) is the RFC 8785 serialization only for values within that range.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Value {
    /// `null`.
    Null,
    /// `true` or `false`.
    Bool(bool),
    /// An integer with absolute value below 2^53.
    Int(i64),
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
/// Besides RFC 8259 syntax, the whole input must be valid UTF-8 without a byte order mark, nesting is limited to 128
/// levels, object member names must be unique after unescaping, and numbers must be integers with absolute value
/// below 2^53.
///
/// # Errors
///
/// Returns [`FormatError::DuplicateKey`], [`FormatError::NotInteger`] or [`FormatError::IntegerRange`] for the
/// first violation of those rules, and [`FormatError::Json`] for any other malformed input.
pub fn parse(bytes: &[u8]) -> Result<Value, FormatError> {
    let failure = Cell::new(None);
    let mut deserializer = serde_json::Deserializer::from_slice(bytes);
    let outcome = ValueSeed { failure: &failure }
        .deserialize(&mut deserializer)
        .and_then(|value| deserializer.end().map(|()| value));
    outcome.map_err(|_| failure.get().unwrap_or(FormatError::Json))
}

#[derive(Clone, Copy)]
struct ValueSeed<'a> {
    failure: &'a Cell<Option<FormatError>>,
}

impl<'a> ValueSeed<'a> {
    fn reject<T, E: de::Error>(self, error: FormatError) -> Result<T, E> {
        self.failure.set(Some(error));
        Err(E::custom(error))
    }
}

impl<'de> DeserializeSeed<'de> for ValueSeed<'_> {
    type Value = Value;

    fn deserialize<D: Deserializer<'de>>(self, deserializer: D) -> Result<Value, D::Error> {
        deserializer.deserialize_any(self)
    }
}

impl<'de> Visitor<'de> for ValueSeed<'_> {
    type Value = Value;

    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("a JSON value")
    }

    fn visit_unit<E: de::Error>(self) -> Result<Value, E> {
        Ok(Value::Null)
    }

    fn visit_bool<E: de::Error>(self, v: bool) -> Result<Value, E> {
        Ok(Value::Bool(v))
    }

    fn visit_i64<E: de::Error>(self, v: i64) -> Result<Value, E> {
        if v.unsigned_abs() > MAX_SAFE_INTEGER.unsigned_abs() {
            return self.reject(FormatError::IntegerRange);
        }
        Ok(Value::Int(v))
    }

    fn visit_u64<E: de::Error>(self, v: u64) -> Result<Value, E> {
        match i64::try_from(v) {
            Ok(n) => self.visit_i64(n),
            Err(_) => self.reject(FormatError::IntegerRange),
        }
    }

    fn visit_f64<E: de::Error>(self, _: f64) -> Result<Value, E> {
        self.reject(FormatError::NotInteger)
    }

    fn visit_str<E: de::Error>(self, v: &str) -> Result<Value, E> {
        Ok(Value::String(v.into()))
    }

    fn visit_string<E: de::Error>(self, v: String) -> Result<Value, E> {
        Ok(Value::String(v))
    }

    fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Value, A::Error> {
        let mut items = Vec::new();
        while let Some(item) = seq.next_element_seed(self)? {
            items.push(item);
        }
        Ok(Value::Array(items))
    }

    fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Value, A::Error> {
        let mut members = BTreeMap::new();
        while let Some(key) = map.next_key::<String>()? {
            let value = map.next_value_seed(self)?;
            if members.insert(key, value).is_some() {
                return self.reject(FormatError::DuplicateKey);
            }
        }
        Ok(Value::Object(members))
    }
}
