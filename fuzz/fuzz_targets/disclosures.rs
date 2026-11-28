#![no_main]

use glemo_formats::json::{self, Value};
use glemo_formats::{Code, base64url};
use glemo_verify_core::fuzzing::apply_disclosures;
use libfuzzer_sys::fuzz_target;
use sha2::{Digest, Sha256};

const MAX_SKEW: u64 = 300;

fuzz_target!(|data: &[u8]| {
    let mut parts = data.split(|byte| *byte == 0);
    let Some(payload) = parts.next() else {
        return;
    };
    let Ok(root) = json::parse(payload) else {
        return;
    };
    let texts: Vec<String> = parts
        .map(|part| String::from_utf8_lossy(part).into_owned())
        .collect();
    let texts: Vec<&str> = texts.iter().map(String::as_str).collect();
    check(&root, &texts);
    check(&with_digests(&root, &texts), &texts);
});

fn check(root: &Value, texts: &[&str]) {
    let outcome = apply_disclosures(root, texts, MAX_SKEW);
    assert_eq!(outcome, apply_disclosures(root, texts, MAX_SKEW));
    match outcome {
        Ok((claims, _)) => assert!(is_clean(&claims), "{claims:?}"),
        Err(code) => assert!(!is_warning(code), "{code:?}"),
    }
}

fn is_warning(code: Code) -> bool {
    code.is_warning()
}

fn is_clean(value: &Value) -> bool {
    match value {
        Value::Object(members) => members.iter().all(|(name, member)| {
            name != "_sd" && name != "_sd_alg" && name != "..." && is_clean(member)
        }),
        Value::Array(items) => items.iter().all(is_clean),
        _ => true,
    }
}

fn contains(value: &Value, text: &str) -> bool {
    match value {
        Value::String(found) => found == text,
        Value::Object(members) => members.values().any(|member| contains(member, text)),
        Value::Array(items) => items.iter().any(|item| contains(item, text)),
        _ => false,
    }
}

fn first_array(value: &mut Value) -> Option<&mut Vec<Value>> {
    match value {
        Value::Array(items) => Some(items),
        Value::Object(members) => members.values_mut().find_map(first_array),
        _ => None,
    }
}

fn with_digests(root: &Value, texts: &[&str]) -> Value {
    let mut root = root.clone();
    for text in texts {
        let digest = base64url::encode(&Sha256::digest(text.as_bytes()));
        if contains(&root, &digest) {
            continue;
        }
        let Ok(bytes) = base64url::decode(text) else {
            continue;
        };
        let Ok(Value::Array(items)) = json::parse(&bytes) else {
            continue;
        };
        match items.len() {
            3 => {
                if let Value::Object(members) = &mut root {
                    let listed = members
                        .entry("_sd".to_owned())
                        .or_insert_with(|| Value::Array(Vec::new()));
                    if let Value::Array(listed) = listed {
                        listed.push(Value::String(digest));
                    }
                }
            }
            2 => {
                if let Some(array) = first_array(&mut root) {
                    let mut placeholder = std::collections::BTreeMap::new();
                    placeholder.insert("...".to_owned(), Value::String(digest));
                    array.push(Value::Object(placeholder));
                }
            }
            _ => {}
        }
    }
    root
}
