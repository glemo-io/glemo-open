use super::types::Digest;

const MAX_DNS_NAME: usize = 253;
const MAX_DNS_LABEL: usize = 63;

pub(super) fn is_uuid_v7(text: &str) -> bool {
    let bytes = text.as_bytes();
    bytes.len() == 36
        && bytes.iter().enumerate().all(|(index, &byte)| match index {
            8 | 13 | 18 | 23 => byte == b'-',
            14 => byte == b'7',
            19 => matches!(byte, b'8' | b'9' | b'a' | b'b'),
            _ => matches!(byte, b'0'..=b'9' | b'a'..=b'f'),
        })
}

pub(super) fn is_region(text: &str) -> bool {
    let Some((head, tail)) = text.as_bytes().split_at_checked(2) else {
        return false;
    };
    if !head.iter().all(u8::is_ascii_lowercase) {
        return false;
    }
    let mut in_group = false;
    let mut group_len = 0_usize;
    for &byte in tail {
        match byte {
            b'-' => {
                if in_group && group_len == 0 {
                    return false;
                }
                in_group = true;
                group_len = 0;
            }
            b'a'..=b'z' | b'0'..=b'9' if in_group => group_len += 1,
            _ => return false,
        }
    }
    !in_group || group_len > 0
}

pub(super) fn is_dns_name(text: &str) -> bool {
    text.len() <= MAX_DNS_NAME
        && text.split('.').all(|label| {
            !label.is_empty()
                && label.len() <= MAX_DNS_LABEL
                && !label.starts_with('-')
                && !label.ends_with('-')
                && label
                    .bytes()
                    .all(|byte| matches!(byte, b'a'..=b'z' | b'0'..=b'9' | b'-'))
        })
}

fn is_unreserved(byte: u8) -> bool {
    byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'.' | b'_' | b'~')
}

fn is_sub_delim(byte: u8) -> bool {
    matches!(
        byte,
        b'!' | b'$' | b'&' | b'\'' | b'(' | b')' | b'*' | b'+' | b',' | b';' | b'='
    )
}

fn uri_characters(text: &str, extra: &[u8]) -> bool {
    let bytes = text.as_bytes();
    let mut index = 0;
    while let Some(&byte) = bytes.get(index) {
        if byte == b'%' {
            let escape = bytes.get(index + 1..index + 3);
            if !escape.is_some_and(|pair| pair.iter().all(u8::is_ascii_hexdigit)) {
                return false;
            }
            index += 3;
        } else if is_unreserved(byte)
            || is_sub_delim(byte)
            || matches!(byte, b':' | b'@')
            || extra.contains(&byte)
        {
            index += 1;
        } else {
            return false;
        }
    }
    true
}

fn is_authority(text: &str) -> bool {
    let (host, port) = match text.rsplit_once(':') {
        Some((host, port)) => (host, Some(port)),
        None => (text, None),
    };
    is_dns_name(host)
        && port.is_none_or(|port| {
            port.bytes().all(|byte| byte.is_ascii_digit())
                && port.parse::<u16>().is_ok_and(|number| number > 0)
        })
}

fn split_https(text: &str) -> Option<&str> {
    let rest = text.strip_prefix("https://")?;
    let end = rest.find(['/', '?', '#']).unwrap_or(rest.len());
    let (authority, tail) = rest.split_at_checked(end)?;
    is_authority(authority).then_some(tail)
}

pub(crate) fn is_https_issuer(text: &str) -> bool {
    split_https(text).is_some_and(|tail| {
        tail.is_empty()
            || (tail.starts_with('/') && !tail.ends_with('/') && uri_characters(tail, b"/"))
    })
}

pub(crate) fn is_https_uri(text: &str) -> bool {
    split_https(text).is_some_and(|tail| {
        let (path, query) = match tail.split_once('?') {
            Some((path, query)) => (path, Some(query)),
            None => (tail, None),
        };
        (path.is_empty() || path.starts_with('/'))
            && uri_characters(path, b"/")
            && query.is_none_or(|query| uri_characters(query, b"/?"))
    })
}

pub(super) fn is_absolute_uri(text: &str) -> bool {
    let Some((scheme, rest)) = text.split_once(':') else {
        return false;
    };
    let mut scheme_bytes = scheme.bytes();
    scheme_bytes
        .next()
        .is_some_and(|first| first.is_ascii_alphabetic())
        && scheme_bytes
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'+' | b'-' | b'.'))
        && !rest.is_empty()
        && uri_characters(rest, b"/?#[]")
}

pub(super) fn is_audience(text: &str) -> bool {
    match text.strip_prefix("urn:glemo:tenant:") {
        Some(id) => !id.is_empty() && id.bytes().all(is_unreserved),
        None => is_https_uri(text),
    }
}

pub(super) fn is_policy_id(text: &str) -> bool {
    let bytes = text.as_bytes();
    let slug = (3..=64).contains(&bytes.len())
        && bytes
            .first()
            .is_some_and(|&first| matches!(first, b'a'..=b'z' | b'0'..=b'9'))
        && bytes
            .iter()
            .all(|&byte| matches!(byte, b'a'..=b'z' | b'0'..=b'9' | b'.' | b'-'));
    slug || is_absolute_uri(text)
}

pub(super) fn is_token(text: &str) -> bool {
    !text.is_empty() && text.len() <= 128 && text.bytes().all(|byte| byte.is_ascii_graphic())
}

pub(super) fn is_reason_code(text: &str) -> bool {
    let bytes = text.as_bytes();
    (3..=64).contains(&bytes.len())
        && bytes.first().is_some_and(u8::is_ascii_uppercase)
        && bytes
            .iter()
            .all(|&byte| byte.is_ascii_uppercase() || byte.is_ascii_digit() || byte == b'_')
}

pub(super) fn is_evidence_id(text: &str) -> bool {
    text.strip_prefix("ev-").is_some_and(|digits| {
        (1..=3).contains(&digits.len()) && digits.bytes().all(|byte| byte.is_ascii_digit())
    })
}

pub(super) fn is_currency(text: &str) -> bool {
    text.len() == 3 && text.bytes().all(|byte| byte.is_ascii_uppercase())
}

pub(super) fn is_scheme(text: &str) -> bool {
    text.bytes()
        .next()
        .is_some_and(|first| first.is_ascii_lowercase())
        && text
            .bytes()
            .all(|byte| matches!(byte, b'a'..=b'z' | b'0'..=b'9' | b'-'))
}

pub(super) fn is_ext_key(text: &str) -> bool {
    is_reverse_domain(text) || is_absolute_uri(text)
}

fn is_reverse_domain(text: &str) -> bool {
    let mut labels = text.split('.');
    let top = labels.next().unwrap_or("");
    let mut count = 1;
    let rest_ok = labels.all(|label| {
        count += 1;
        !label.is_empty()
            && label
                .bytes()
                .all(|byte| matches!(byte, b'a'..=b'z' | b'0'..=b'9' | b'_' | b'-'))
    });
    count >= 2 && rest_ok && !top.is_empty() && top.bytes().all(|byte| byte.is_ascii_lowercase())
}

pub(super) fn is_pseudonym(text: &str) -> bool {
    text.strip_prefix("urn:glemo:sub:")
        .is_some_and(|hash| Digest::from_base64url(hash).is_ok())
}

pub(super) fn is_selector_path(text: &str) -> bool {
    let Some(mut rest) = text.strip_prefix('$') else {
        return false;
    };
    while !rest.is_empty() {
        if let Some(after) = rest.strip_prefix('.') {
            let len = after
                .bytes()
                .take_while(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'-'))
                .count();
            match after.split_at_checked(len) {
                Some((_, tail)) if len > 0 => rest = tail,
                _ => return false,
            }
        } else if let Some(after) = rest.strip_prefix('[') {
            let len = after.bytes().take_while(u8::is_ascii_digit).count();
            let Some((_, tail)) = after.split_at_checked(len) else {
                return false;
            };
            match tail.strip_prefix(']') {
                Some(tail) if len > 0 => rest = tail,
                _ => return false,
            }
        } else {
            return false;
        }
    }
    true
}

pub(crate) fn is_version_part(text: &str) -> bool {
    !text.is_empty()
        && !(text.len() > 1 && text.starts_with('0'))
        && text.bytes().all(|byte| byte.is_ascii_digit())
}

#[cfg(test)]
mod tests;
