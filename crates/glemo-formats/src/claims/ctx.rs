use super::scalar;
use super::types::Digest;
use crate::Code;
use crate::base64url;
use crate::header::Alg;
use crate::json::Value;
use alloc::collections::{BTreeMap, BTreeSet};
use alloc::string::{String, ToString};
use alloc::vec::Vec;
use core::fmt;

/// The most findings of one [`Code`] that a validation reports; later ones are dropped.
pub const MAX_FINDINGS_PER_CODE: usize = 32;

/// The clock skew, in seconds, that profile section 3.2 allows by default (`max_skew`).
pub const DEFAULT_MAX_SKEW: u64 = 300;

pub(super) type Members = BTreeMap<String, Value>;

pub(super) mod phase {
    pub(in crate::claims) const PARSE: u8 = 0;
    pub(in crate::claims) const PROFILE: u8 = 1;
    pub(in crate::claims) const HASH: u8 = 2;
    pub(in crate::claims) const SCHEMA: u8 = 3;
    pub(in crate::claims) const CRIT: u8 = 4;
    pub(in crate::claims) const ENUM: u8 = 5;
    pub(in crate::claims) const REASON: u8 = 6;
    pub(in crate::claims) const TIME: u8 = 7;
    pub(in crate::claims) const TRUST: u8 = 8;
    pub(in crate::claims) const ATTESTORS: u8 = 9;
}

/// One violation of the payload rules of profile section 3.2 step 3.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct Finding {
    /// The registry code the violation is reported under.
    pub code: Code,
    /// The JSON Pointer (RFC 6901) of the offending member, empty for the whole payload.
    pub path: String,
    /// A short, fixed description of the rule.
    pub detail: &'static str,
}

impl Finding {
    pub(super) fn at_root(code: Code, detail: &'static str) -> Self {
        Self {
            code,
            path: String::new(),
            detail,
        }
    }
}

impl fmt::Display for Finding {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{} at {:?}: {}", self.code, self.path, self.detail)
    }
}

fn rank(code: Code) -> u8 {
    match code {
        Code::Parse | Code::Canon => phase::PARSE,
        Code::ProfileUnsupported => phase::PROFILE,
        Code::HashAlg => phase::HASH,
        Code::CritUnsupported => phase::CRIT,
        Code::EnumUnknown => phase::ENUM,
        Code::ReasonRequired => phase::REASON,
        Code::TrustLevelInconsistent => phase::TRUST,
        Code::AttestorSet => phase::ATTESTORS,
        _ => phase::SCHEMA,
    }
}

#[derive(Clone, Copy)]
enum Segment<'a> {
    Root,
    Key(&'a str),
    Index(usize),
}

/// The position of a value inside the payload, kept on the stack and rendered only when a finding is reported.
#[derive(Clone, Copy)]
pub(super) struct At<'a> {
    parent: Option<&'a At<'a>>,
    segment: Segment<'a>,
}

impl At<'static> {
    pub(super) const ROOT: Self = Self {
        parent: None,
        segment: Segment::Root,
    };
}

impl At<'_> {
    pub(super) fn key<'b>(&'b self, key: &'b str) -> At<'b> {
        At {
            parent: Some(self),
            segment: Segment::Key(key),
        }
    }

    pub(super) fn index(&self, index: usize) -> At<'_> {
        At {
            parent: Some(self),
            segment: Segment::Index(index),
        }
    }

    fn render(&self) -> String {
        let mut segments = Vec::new();
        let mut current = Some(self);
        while let Some(at) = current {
            segments.push(at.segment);
            current = at.parent;
        }
        let mut out = String::new();
        for segment in segments.into_iter().rev() {
            match segment {
                Segment::Root => {}
                Segment::Key(key) => {
                    out.push('/');
                    for c in key.chars() {
                        match c {
                            '~' => out.push_str("~0"),
                            '/' => out.push_str("~1"),
                            c => out.push(c),
                        }
                    }
                }
                Segment::Index(index) => {
                    out.push('/');
                    out.push_str(&index.to_string());
                }
            }
        }
        out
    }
}

pub(super) struct Ctx {
    entries: Vec<(u8, Finding)>,
    counts: BTreeMap<Code, usize>,
    seen: BTreeSet<Digest>,
    pub(super) max_skew: u64,
}

impl Ctx {
    pub(super) fn new(max_skew: u64) -> Self {
        Self {
            entries: Vec::new(),
            counts: BTreeMap::new(),
            seen: BTreeSet::new(),
            max_skew,
        }
    }

    pub(super) fn fail(&mut self, code: Code, at: &At<'_>, detail: &'static str) {
        self.fail_in(rank(code), code, at, detail);
    }

    pub(super) fn fail_in(&mut self, rank: u8, code: Code, at: &At<'_>, detail: &'static str) {
        let count = self.counts.entry(code).or_insert(0);
        if *count >= MAX_FINDINGS_PER_CODE {
            return;
        }
        *count += 1;
        self.entries.push((
            rank,
            Finding {
                code,
                path: at.render(),
                detail,
            },
        ));
    }

    pub(super) fn schema(&mut self, at: &At<'_>, detail: &'static str) {
        self.fail(Code::Schema, at, detail);
    }

    pub(super) fn has(&self, code: Code) -> bool {
        self.counts.contains_key(&code)
    }

    pub(super) fn finish_with<T>(mut self, outcome: Option<T>) -> Result<T, Vec<Finding>> {
        match outcome {
            Some(value) if self.entries.is_empty() => Ok(value),
            _ => {
                if self.entries.is_empty() {
                    self.schema(&At::ROOT, "the payload is not valid");
                }
                self.entries.sort_by_key(|(rank, _)| *rank);
                Err(self
                    .entries
                    .into_iter()
                    .map(|(_, finding)| finding)
                    .collect())
            }
        }
    }

    pub(super) fn object<'v>(&mut self, value: &'v Value, at: &At<'_>) -> Option<&'v Members> {
        let members = self.object_with_digests(value, at)?;
        if members.contains_key("_sd") {
            self.schema(
                &at.key("_sd"),
                "selective disclosure is defined only for the top level and the selectors",
            );
        }
        Some(members)
    }

    pub(super) fn object_with_digests<'v>(
        &mut self,
        value: &'v Value,
        at: &At<'_>,
    ) -> Option<&'v Members> {
        if let Value::Object(members) = value {
            Some(members)
        } else {
            self.schema(at, "must be an object");
            None
        }
    }

    pub(super) fn array<'v>(&mut self, value: &'v Value, at: &At<'_>) -> Option<&'v [Value]> {
        if let Value::Array(items) = value {
            Some(items)
        } else {
            self.schema(at, "must be an array");
            None
        }
    }

    pub(super) fn string<'v>(&mut self, value: &'v Value, at: &At<'_>) -> Option<&'v str> {
        if let Value::String(text) = value {
            Some(text)
        } else {
            self.schema(at, "must be a string");
            None
        }
    }

    pub(super) fn text(&mut self, value: &Value, at: &At<'_>) -> Option<String> {
        let text = self.string(value, at)?;
        if text.is_empty() {
            self.schema(at, "must not be empty");
            None
        } else {
            Some(text.into())
        }
    }

    pub(super) fn boolean(&mut self, value: &Value, at: &At<'_>) -> Option<bool> {
        if let Value::Bool(flag) = value {
            Some(*flag)
        } else {
            self.schema(at, "must be a boolean");
            None
        }
    }

    pub(super) fn natural(&mut self, value: &Value, at: &At<'_>) -> Option<u64> {
        let natural = match value {
            Value::Int(n) => u64::try_from(n.get()).ok(),
            _ => None,
        };
        if natural.is_none() {
            self.schema(at, "must be a non-negative integer");
        }
        natural
    }

    pub(super) fn matching(
        &mut self,
        value: &Value,
        at: &At<'_>,
        valid: fn(&str) -> bool,
        detail: &'static str,
    ) -> Option<String> {
        let text = self.string(value, at)?;
        if valid(text) {
            Some(text.into())
        } else {
            self.schema(at, detail);
            None
        }
    }

    pub(super) fn digest(&mut self, value: &Value, at: &At<'_>) -> Option<Digest> {
        let text = self.string(value, at)?;
        if let Ok(digest) = Digest::from_base64url(text) {
            Some(digest)
        } else {
            self.schema(at, "must be the unpadded base64url of 32 bytes");
            None
        }
    }

    pub(super) fn kid(&mut self, value: &Value, at: &At<'_>) -> Option<String> {
        let text = self.string(value, at)?;
        if Digest::from_base64url(text).is_ok() {
            Some(text.into())
        } else {
            self.schema(at, "must be a JWK thumbprint of 32 bytes");
            None
        }
    }

    pub(super) fn bytes(&mut self, value: &Value, at: &At<'_>) -> Option<Vec<u8>> {
        let text = self.string(value, at)?;
        match base64url::decode(text) {
            Ok(bytes) if !bytes.is_empty() => Some(bytes),
            _ => {
                self.schema(at, "must be non-empty unpadded base64url");
                None
            }
        }
    }

    pub(super) fn choice<E>(
        &mut self,
        value: &Value,
        at: &At<'_>,
        parse: fn(&str) -> Option<E>,
    ) -> Option<E> {
        let name = self.string(value, at)?;
        let parsed = parse(name);
        if parsed.is_none() {
            self.fail(
                Code::EnumUnknown,
                at,
                "value is not in the closed enumeration",
            );
        }
        parsed
    }

    pub(super) fn alg_in(&mut self, value: &Value, at: &At<'_>, allowed: &[Alg]) -> Option<Alg> {
        let name = self.string(value, at)?;
        match name.parse::<Alg>() {
            Ok(alg) if allowed.contains(&alg) => Some(alg),
            _ => {
                self.fail(
                    Code::AlgNotAllowed,
                    at,
                    "algorithm is not allowed in this position",
                );
                None
            }
        }
    }

    pub(super) fn alg(&mut self, value: &Value, at: &At<'_>) -> Option<Alg> {
        self.alg_in(value, at, &[Alg::Es256, Alg::MlDsa65, Alg::EdDsa])
    }

    pub(super) fn field<T>(
        &mut self,
        members: &Members,
        name: &str,
        at: &At<'_>,
        read: impl FnOnce(&mut Self, &Value, &At<'_>) -> Option<T>,
    ) -> Option<T> {
        let child = at.key(name);
        if let Some(value) = members.get(name) {
            read(self, value, &child)
        } else {
            self.schema(&child, "required member is missing");
            None
        }
    }

    pub(super) fn optional<T>(
        &mut self,
        members: &Members,
        name: &str,
        at: &At<'_>,
        read: impl FnOnce(&mut Self, &Value, &At<'_>) -> Option<T>,
    ) -> Option<Option<T>> {
        match members.get(name) {
            None => Some(None),
            Some(value) => read(self, value, &at.key(name)).map(Some),
        }
    }

    pub(super) fn list<T>(
        &mut self,
        value: &Value,
        at: &At<'_>,
        min: usize,
        mut read: impl FnMut(&mut Self, &Value, &At<'_>) -> Option<T>,
    ) -> Option<Vec<T>> {
        let items = self.array(value, at)?;
        let mut valid = true;
        if items.len() < min {
            self.schema(at, "has too few elements");
            valid = false;
        }
        let mut out = Vec::new();
        for (index, item) in items.iter().enumerate() {
            match read(self, item, &at.index(index)) {
                Some(element) => out.push(element),
                None => valid = false,
            }
        }
        valid.then_some(out)
    }

    pub(super) fn digests(
        &mut self,
        value: &Value,
        at: &At<'_>,
        min: usize,
    ) -> Option<Vec<Digest>> {
        self.list(value, at, min, Self::digest)
    }

    pub(super) fn payload_digests(
        &mut self,
        value: &Value,
        at: &At<'_>,
        min: usize,
    ) -> Option<Vec<Digest>> {
        self.list(value, at, min, |ctx, element, at| {
            let digest = ctx.digest(element, at)?;
            if ctx.seen.insert(digest) {
                Some(digest)
            } else {
                ctx.schema(at, "digest appears more than once in the payload");
                None
            }
        })
    }

    pub(super) fn https_uri(&mut self, value: &Value, at: &At<'_>) -> Option<String> {
        self.matching(value, at, scalar::is_https_uri, "must be an https URI")
    }

    pub(super) fn uri(&mut self, value: &Value, at: &At<'_>) -> Option<String> {
        self.matching(
            value,
            at,
            scalar::is_absolute_uri,
            "must be an absolute URI",
        )
    }

    pub(super) fn dns_name(&mut self, value: &Value, at: &At<'_>) -> Option<String> {
        self.matching(
            value,
            at,
            scalar::is_dns_name,
            "must be a lowercase DNS name",
        )
    }

    pub(super) fn uuid(&mut self, value: &Value, at: &At<'_>) -> Option<String> {
        self.matching(
            value,
            at,
            scalar::is_uuid_v7,
            "must be a lowercase UUIDv7 of 36 characters",
        )
    }

    pub(super) fn pseudonym(&mut self, value: &Value, at: &At<'_>) -> Option<String> {
        self.matching(
            value,
            at,
            scalar::is_pseudonym,
            "must be urn:glemo:sub: followed by a 32-byte hash",
        )
    }
}
