//! Step 8 of profile section 3.2: the disclosures of a receipt, checked against the digests of the payload and applied
//! as RFC 9901 section 7.3 describes the processing of a verifier.

use alloc::collections::{BTreeMap, BTreeSet};
use alloc::format;
use alloc::string::{String, ToString};
use alloc::vec::Vec;
use glemo_formats::claims::Claims;
use glemo_formats::json::{self, Value};
use glemo_formats::{Code, base64url};
use sha2::{Digest, Sha256};

const MAX_NESTING: usize = 32;
const MIN_SALT_BYTES: usize = 16;
const TOP_LEVEL_DISCLOSABLE: [&str; 5] = ["sub", "agent", "delegator", "posture", "authorization"];

/// Why the disclosures were rejected.
pub(crate) struct Rejection {
    pub(crate) code: Code,
    pub(crate) detail: String,
}

fn reject<T>(code: Code, detail: impl Into<String>) -> Result<T, Rejection> {
    Err(Rejection {
        code,
        detail: detail.into(),
    })
}

/// The payload with the disclosures applied, and whether a disclosure carried a salt of less than 128 bits.
pub(crate) struct Applied {
    pub(crate) claims: Value,
    pub(crate) short_salt: bool,
}

struct Disclosure {
    name: Option<String>,
    value: Value,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Site {
    Top,
    EvidenceList,
    EvidenceItem,
    SelectorList,
    Selector,
    Other,
}

/// The texts of the disclosures of one receipt: the ones it carries and the ones the caller supplies, each list free
/// of repeats, and a text in both counted once.
///
/// # Errors
///
/// `E_DISCLOSURE_DIGEST` for a text that appears twice in one list.
pub(crate) fn merge<'a>(
    carried: &'a [String],
    supplied: &'a [&'a str],
) -> Result<Vec<&'a str>, Rejection> {
    let mut seen = BTreeSet::new();
    let mut texts = Vec::new();
    for text in carried.iter().map(String::as_str) {
        if !seen.insert(text) {
            return reject(Code::DisclosureDigest, "a disclosure is carried twice");
        }
        texts.push(text);
    }
    let mut given = BTreeSet::new();
    for text in supplied {
        if !given.insert(*text) {
            return reject(Code::DisclosureDigest, "a disclosure is supplied twice");
        }
        if seen.insert(text) {
            texts.push(text);
        }
    }
    Ok(texts)
}

/// Checks `texts` against the digests in `root` and applies them.
///
/// Every disclosure is the base64url text of a JSON array of 3 elements for a member of an object or 2 for an element
/// of an array; its digest, the SHA-256 of the text, appears exactly once among the `_sd` arrays of the payload, and
/// no digest of the payload, disclosed or not, appears twice. A disclosure is allowed only where the profile has one:
/// the claims `sub`, `agent`, `delegator`, `posture` and `authorization` of the top level and the `value` of a
/// selector; `_sd` and `"..."` anywhere else are `E_SCHEMA`, with or without a disclosure. The name does not collide
/// with a member that is already there. `_sd`, `_sd_alg` and `"..."` do not appear in the result, which is the payload
/// with the disclosed values in place, with no disclosure at all as well.
///
/// The claims that result are validated as step 3 validates a payload, with the disclosed claims in the clear and the
/// top-level `_sd` reduced to the digests no disclosure matched: a disclosed claim obeys the rules of its plain form,
/// and a required claim that is neither in the clear nor disclosed needs a digest of its own that is left unmatched.
pub(crate) fn apply(root: &Value, texts: &[&str], max_skew: u64) -> Result<Applied, Rejection> {
    let mut disclosures = BTreeMap::new();
    let mut short_salt = false;
    for text in texts {
        let (digest, disclosure, short) = read(text)?;
        short_salt |= short;
        disclosures.insert(digest, disclosure);
    }
    no_digest_repeats(root)?;
    let mut run = Run {
        disclosures,
        used: BTreeSet::new(),
        top: Vec::new(),
    };
    let claims = run.rebuild(root, Site::Top, 1)?;
    if run.used.len() != run.disclosures.len() {
        return reject(
            Code::DisclosureDigest,
            "a disclosure has no digest in the payload",
        );
    }
    let mut plain = root.clone();
    if let Value::Object(members) = &mut plain {
        if let Some(Value::Array(digests)) = members.get_mut("_sd") {
            digests.retain(
                |digest| !matches!(digest, Value::String(digest) if run.used.contains(digest)),
            );
        }
        members.extend(run.top);
    }
    if let Err(findings) = Claims::from_value_with_skew(&plain, max_skew) {
        let first = findings.first();
        return reject(
            first.map_or(Code::Schema, |finding| finding.code),
            format!(
                "{}: {}",
                first.map_or("", |finding| finding.path.as_str()),
                first.map_or("a disclosed claim is not valid", |finding| finding.detail)
            ),
        );
    }
    Ok(Applied { claims, short_salt })
}

/// The digests of the payload, those of the `_sd` arrays and those of the `"..."` placeholders, each appear once.
fn no_digest_repeats(root: &Value) -> Result<(), Rejection> {
    let repeated = || {
        reject(
            Code::DisclosureDigest,
            "a digest appears more than once in the payload",
        )
    };
    let mut seen = BTreeSet::new();
    let mut pending = Vec::from([root]);
    while let Some(value) = pending.pop() {
        match value {
            Value::Object(members) => {
                for (name, member) in members {
                    match (name.as_str(), member) {
                        ("_sd", Value::Array(listed)) => {
                            for digest in listed {
                                if let Value::String(digest) = digest {
                                    if !seen.insert(digest.as_str()) {
                                        return repeated();
                                    }
                                }
                            }
                        }
                        _ => pending.push(member),
                    }
                }
            }
            Value::Array(items) => {
                for item in items {
                    match placeholder(item) {
                        Some(digest) => {
                            if !seen.insert(digest) {
                                return repeated();
                            }
                        }
                        None => pending.push(item),
                    }
                }
            }
            _ => {}
        }
    }
    Ok(())
}

fn read(text: &str) -> Result<(String, Disclosure, bool), Rejection> {
    let malformed = || {
        reject(
            Code::DisclosureDigest,
            "a disclosure is not the base64url of a JSON array of 2 or 3 elements",
        )
    };
    let Ok(bytes) = base64url::decode(text) else {
        return malformed();
    };
    let Ok(Value::Array(items)) = json::parse(&bytes) else {
        return malformed();
    };
    let digest = base64url::encode(&Sha256::digest(text.as_bytes()));
    let mut items = items.into_iter();
    let (Some(Value::String(salt)), Some(second), third, None) =
        (items.next(), items.next(), items.next(), items.next())
    else {
        return malformed();
    };
    let short = !base64url::decode(&salt).is_ok_and(|salt| salt.len() >= MIN_SALT_BYTES);
    let disclosure = match (second, third) {
        (Value::String(name), Some(value)) => {
            if name == "_sd" || name == "..." {
                return reject(
                    Code::DisclosureCollision,
                    "a disclosure may not be named _sd or ...",
                );
            }
            Disclosure {
                name: Some(name),
                value,
            }
        }
        (value, None) => Disclosure { name: None, value },
        _ => return malformed(),
    };
    Ok((digest, disclosure, short))
}

struct Run {
    disclosures: BTreeMap<String, Disclosure>,
    used: BTreeSet<String>,
    /// The values disclosed at the top level, by name, to validate them as plain claims.
    top: Vec<(String, Value)>,
}

impl Run {
    fn take(&mut self, digest: &str) -> Result<Option<&Disclosure>, Rejection> {
        if !self.disclosures.contains_key(digest) {
            return Ok(None);
        }
        if !self.used.insert(digest.to_string()) {
            return reject(Code::DisclosureDigest, "a digest appears more than once");
        }
        Ok(self.disclosures.get(digest))
    }

    fn rebuild(&mut self, value: &Value, site: Site, depth: usize) -> Result<Value, Rejection> {
        match value {
            Value::Object(members) => {
                if depth > MAX_NESTING {
                    return reject(Code::Parse, "disclosed claims are nested too deeply");
                }
                self.object(members, site, depth)
            }
            Value::Array(items) => {
                if depth > MAX_NESTING {
                    return reject(Code::Parse, "disclosed claims are nested too deeply");
                }
                let mut out = Vec::new();
                for item in items {
                    if placeholder(item).is_some() {
                        return reject(
                            Code::Schema,
                            "an array element disclosure is not allowed: the profile has none",
                        );
                    }
                    let child = match site {
                        Site::EvidenceList => Site::EvidenceItem,
                        Site::SelectorList => Site::Selector,
                        _ => Site::Other,
                    };
                    out.push(self.rebuild(item, child, depth + 1)?);
                }
                Ok(Value::Array(out))
            }
            other => Ok(other.clone()),
        }
    }

    fn object(
        &mut self,
        members: &BTreeMap<String, Value>,
        site: Site,
        depth: usize,
    ) -> Result<Value, Rejection> {
        let mut out = BTreeMap::new();
        for (name, value) in members {
            if name == "_sd" || (name == "_sd_alg" && site == Site::Top) {
                continue;
            }
            let child = match (site, name.as_str()) {
                (Site::Top, "evidence") => Site::EvidenceList,
                (Site::EvidenceItem, "selectors") => Site::SelectorList,
                _ => Site::Other,
            };
            out.insert(name.clone(), self.rebuild(value, child, depth + 1)?);
        }
        let Some(digests) = members.get("_sd") else {
            return Ok(Value::Object(out));
        };
        if !matches!(site, Site::Top | Site::Selector) {
            return reject(
                Code::Schema,
                "_sd is allowed only at the top level and in a selector",
            );
        }
        let Value::Array(digests) = digests else {
            return reject(Code::Schema, "_sd is not an array");
        };
        for digest in digests {
            let Value::String(digest) = digest else {
                return reject(Code::Schema, "a digest of _sd is not a string");
            };
            let Some(disclosure) = self.take(digest)? else {
                continue;
            };
            let Some(name) = disclosure.name.clone() else {
                return reject(
                    Code::DisclosureDigest,
                    "an array element disclosure for an object digest",
                );
            };
            let value = disclosure.value.clone();
            if out.contains_key(&name) {
                return reject(
                    Code::DisclosureCollision,
                    format!("{name} is already a member at that level"),
                );
            }
            let value = self.rebuild(&value, Site::Other, depth + 1)?;
            check(site, &name, &value, &out)?;
            if site == Site::Top {
                self.top.push((name.clone(), value.clone()));
            }
            out.insert(name, value);
        }
        Ok(Value::Object(out))
    }
}

/// The digest of an array element that is a `{"...": digest}` placeholder.
fn placeholder(item: &Value) -> Option<&str> {
    match item {
        Value::Object(members) if members.len() == 1 => match members.get("...") {
            Some(Value::String(digest)) => Some(digest),
            _ => None,
        },
        _ => None,
    }
}

/// Whether the profile has a disclosure of `name` at `site`, and for a selector value whether it fits the `type`.
///
/// The disclosed claims of the top level are validated as plain claims afterwards, with the rest of the payload.
fn check(
    site: Site,
    name: &str,
    value: &Value,
    siblings: &BTreeMap<String, Value>,
) -> Result<(), Rejection> {
    match (site, name) {
        (Site::Top, name) if TOP_LEVEL_DISCLOSABLE.contains(&name) => Ok(()),
        (Site::Selector, "value") => {
            let fits = match (siblings.get("type"), value) {
                (Some(Value::String(kind)), Value::Int(_)) => kind == "integer",
                (Some(Value::String(kind)), Value::String(_)) => kind == "string",
                (Some(Value::String(kind)), Value::Bool(_)) => kind == "boolean",
                (Some(Value::String(kind)), Value::Null) => kind == "null",
                (Some(Value::String(kind)), Value::Array(_) | Value::Object(_)) => {
                    return reject(
                        Code::Schema,
                        format!("a {kind} selector discloses a scalar"),
                    );
                }
                _ => false,
            };
            let later_type = matches!(
                siblings.get("type"),
                Some(Value::String(kind)) if !["integer", "string", "boolean", "null"].contains(&kind.as_str())
            );
            if fits || later_type {
                Ok(())
            } else {
                reject(Code::Schema, "the value is not of the type of its selector")
            }
        }
        (Site::Top, _) => reject(
            Code::Schema,
            format!("{name} is not a selectively disclosable claim"),
        ),
        (Site::Selector, _) => reject(Code::Schema, "a selector discloses only its value"),
        _ => reject(Code::Schema, "a disclosure is not allowed at that place"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn text(array: &str) -> String {
        base64url::encode(array.as_bytes())
    }

    #[test]
    fn merge_collapses_a_text_in_both_lists_and_rejects_a_repeat_in_one() {
        let carried = ["a".to_string(), "b".to_string()];
        let merged = merge(&carried, &["b", "c"]).ok().expect("merged");
        assert_eq!(merged, ["a", "b", "c"]);
        assert!(merge(&carried, &["c", "c"]).is_err());
        let twice = ["a".to_string(), "a".to_string()];
        assert!(merge(&twice, &[]).is_err());
    }

    #[test]
    fn an_object_disclosure_is_applied_and_the_digests_disappear() {
        let disclosure = text(
            r#"["c2FsdHNhbHRzYWx0c2FsdA","posture",{"risk_state":"normal","signals_hash":"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"}]"#,
        );
        let digest = base64url::encode(&Sha256::digest(disclosure.as_bytes()));
        let root = json::parse(
            format!(
                r#"{{"_sd":["{digest}","{}"],"_sd_alg":"sha-256","a":1}}"#,
                "x".repeat(43)
            )
            .as_bytes(),
        )
        .expect("JSON");
        let (digest, parsed, short) = read(&disclosure).ok().expect("a disclosure");
        let mut run = Run {
            disclosures: BTreeMap::from([(digest, parsed)]),
            used: BTreeSet::new(),
            top: Vec::new(),
        };
        let claims = run.rebuild(&root, Site::Top, 1).ok().expect("applied");
        let expected = json::parse(
            br#"{"a":1,"posture":{"risk_state":"normal","signals_hash":"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"}}"#,
        )
        .expect("JSON");
        assert_eq!(claims, expected);
        assert!(!short);
    }
}

#[cfg(test)]
mod survivors;
