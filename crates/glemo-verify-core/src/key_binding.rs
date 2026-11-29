//! Step 9 of profile section 3.2: the key binding of a presentation (profile section 3.4, RFC 9901 sections 4.3 and
//! 7.3).
//!
//! When a receipt has `cnf` and is presented to a third party, the holder adds a Key Binding JWT: a compact JWS signed
//! with the holder key that names the verifier (`aud`), the occasion (`nonce`), the moment (`iat`) and the exact
//! presentation (`sd_hash`). [`sd_hash`] computes the digest that the token must carry; the rest of the step is run by
//! [`verify_receipt`](crate::verify_receipt).

use crate::options::VerifyOptions;
use crate::sig::{Es256, PublicKey, thumbprint};
use alloc::collections::BTreeMap;
use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;
use glemo_formats::base64url;
use glemo_formats::claims::Cnf;
use glemo_formats::envelope::Envelope;
use glemo_formats::json::Value;
use glemo_formats::kb_jwt::KbJwt;
use sha2::{Digest, Sha256};

/// The `sd_hash` of a presentation of a receipt in this profile (profile section 3.4).
///
/// It is the SHA-256 digest of the US-ASCII bytes of the SD-JWT Compact Serialization that RFC 9901 section 8.1 has
/// the verifier rebuild from a JWS JSON serialized SD-JWT: `protected_0 || "." || payload || "." || signature_0 || "~"`,
/// then each disclosure followed by `"~"`, in the order given. `protected_0`, `payload`, `signature_0` and every
/// disclosure are the base64url texts exactly as they appear in the receipt. The profile fixes the signature of the
/// first entry of `signatures` (RFC 9901 does not name the signature), and the disclosures are the ones of
/// `signatures[0].header.disclosures`, in their order, which is the order the holder presents them in. The digest
/// is returned as bytes: the `sd_hash` claim is their base64url encoding.
#[must_use]
pub fn sd_hash(
    protected_0: &str,
    payload: &str,
    signature_0: &str,
    disclosures: &[&str],
) -> [u8; 32] {
    let mut hash = Sha256::new();
    hash.update(protected_0.as_bytes());
    hash.update(b".");
    hash.update(payload.as_bytes());
    hash.update(b".");
    hash.update(signature_0.as_bytes());
    hash.update(b"~");
    for disclosure in disclosures {
        hash.update(disclosure.as_bytes());
        hash.update(b"~");
    }
    hash.finalize().into()
}

/// Why the time claims of a Key Binding JWT do not agree with the clock of the verifier.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum TimeFault {
    /// `iat` is more than `max_skew` seconds before or after the clock.
    Iat,
    /// `exp` is more than `max_skew` seconds in the past.
    Expired,
    /// `nbf` is more than `max_skew` seconds in the future.
    NotYetValid,
}

/// Checks the time claims of a Key Binding JWT against `now`, in seconds since the Unix epoch.
///
/// `iat` must be within `max_skew` seconds of `now`, in either direction: a token from the future is as suspect as one
/// from the past, since it is made for a presentation that is happening now (RFC 9901 section 7.3, step 5e). `exp`,
/// when present, fails when `now` is more than `max_skew` seconds past it, and `nbf`, when present, fails when it is
/// more than `max_skew` seconds ahead of `now`, the tolerance that step 7 gives the claims of the receipt. The
/// arithmetic cannot overflow: a sum that would is held at `u64::MAX`.
///
/// # Errors
///
/// The first of [`TimeFault::Iat`], [`TimeFault::Expired`] and [`TimeFault::NotYetValid`], in that order, that
/// applies.
pub fn check_time(
    now: u64,
    max_skew: u32,
    iat: u64,
    exp: Option<u64>,
    nbf: Option<u64>,
) -> Result<(), TimeFault> {
    let skew = u64::from(max_skew);
    if now.abs_diff(iat) > skew {
        return Err(TimeFault::Iat);
    }
    if exp.is_some_and(|exp| now > exp.saturating_add(skew)) {
        return Err(TimeFault::Expired);
    }
    if nbf.is_some_and(|nbf| nbf > now.saturating_add(skew)) {
        return Err(TimeFault::NotYetValid);
    }
    Ok(())
}

/// Verifies the Key Binding JWT `kb_jwt` of the receipt `envelope`, whose `cnf` is `cnf`, and returns the reason it
/// is rejected. `apart` holds the disclosures the caller supplied beside those of the header.
///
/// The checks run in this order: the receipt has `cnf`; the options name an audience and a nonce; the token is a
/// well-formed Key Binding JWT; every disclosure supplied apart is also in the header; the holder key is the one `cnf`
/// names; its signature verifies; `aud` and `nonce` are the expected ones; the times agree with the clock; and
/// `sd_hash` is the digest of the presentation of the first signature and the disclosures of the header.
pub(crate) fn verify(
    envelope: &Envelope,
    cnf: Option<&Cnf>,
    kb_jwt: &str,
    apart: &[&str],
    opts: &VerifyOptions,
) -> Result<(), String> {
    let Some(cnf) = cnf else {
        return Err(
            "the receipt has no cnf, so there is no holder key to verify a key-binding JWT with"
                .into(),
        );
    };
    let Some(aud) = opts.expected_aud.as_deref().filter(|aud| !aud.is_empty()) else {
        return Err("no expected audience was given, so the key-binding JWT cannot be bound to this verifier".into());
    };
    let Some(nonce) = opts
        .expected_nonce
        .as_deref()
        .filter(|nonce| !nonce.is_empty())
    else {
        return Err("no expected nonce was given, so the key-binding JWT cannot be bound to this transaction".into());
    };
    let token = KbJwt::parse(kb_jwt)
        .map_err(|error| format!("the key-binding JWT is not well-formed: {error}"))?;
    let carried = envelope.unprotected().disclosures().unwrap_or(&[]);
    if apart
        .iter()
        .any(|text| !carried.iter().any(|carried| carried == text))
    {
        return Err("a disclosure given apart is not in the header of the receipt, so the holder did not bind it".into());
    }
    let key = holder_key(cnf, token.header_jwk())?;
    Es256
        .verify_allowing_high_s(&key, token.signing_input(), token.signature())
        .map_err(|_| String::from("the signature does not verify with the holder key"))?;
    if token.aud != aud {
        return Err("aud is not the expected audience".into());
    }
    if token.nonce != nonce {
        return Err("nonce is not the expected nonce".into());
    }
    check_time(opts.now, opts.max_skew, token.iat, token.exp, token.nbf).map_err(|fault| {
        String::from(match fault {
            TimeFault::Iat => "iat is not within the skew of the clock",
            TimeFault::Expired => "the key-binding JWT has expired",
            TimeFault::NotYetValid => "the key-binding JWT is not yet valid",
        })
    })?;
    let disclosures: Vec<&str> = carried.iter().map(String::as_str).collect();
    let signature_0 = envelope.signatures().first().map(|signature| {
        (
            signature.protected_b64(),
            base64url::encode(signature.signature()),
        )
    });
    let Some((protected_0, signature_0)) = signature_0 else {
        return Err("the receipt has no first signature".into());
    };
    let expected = sd_hash(
        protected_0,
        envelope.payload_b64(),
        &signature_0,
        &disclosures,
    );
    if token.sd_hash != expected {
        return Err("sd_hash is not the digest of the presentation: the first signature and the disclosures of the header".into());
    }
    Ok(())
}

/// The key that `cnf` names as the holder's: `cnf.jwk` itself, or the `jwk` of the token header when `cnf.jkt` is its
/// thumbprint. A `jwk` in the header next to `cnf.jwk` must be the same key.
fn holder_key(
    cnf: &Cnf,
    header_jwk: Option<&BTreeMap<String, Value>>,
) -> Result<PublicKey, String> {
    let from_header = header_jwk
        .map(|members| {
            PublicKey::from_holder_jwk(&Value::Object(members.clone())).map_err(|error| {
                format!("the jwk of the key-binding JWT header is not a usable holder key: {error}")
            })
        })
        .transpose()?;
    match cnf {
        Cnf::Jkt(expected) => {
            let Some(key) = from_header else {
                return Err("the key-binding JWT header has no jwk, which cnf.jkt needs to name the holder key".into());
            };
            if thumbprint(&key) != *expected.as_bytes() {
                return Err(
                    "the jwk of the key-binding JWT header does not have the thumbprint cnf.jkt"
                        .into(),
                );
            }
            Ok(key)
        }
        Cnf::Jwk(members) => {
            let key = PublicKey::from_holder_jwk(&Value::Object(members.clone()))
                .map_err(|error| format!("cnf.jwk is not a usable holder key: {error}"))?;
            if from_header.is_some_and(|header| thumbprint(&header) != thumbprint(&key)) {
                return Err(
                    "the jwk of the key-binding JWT header is not the key of cnf.jwk".into(),
                );
            }
            Ok(key)
        }
        _ => Err("cnf names a key in a form this verifier does not read".into()),
    }
}

#[cfg(test)]
mod tests;
