//! Step 10 of profile section 3.2: the state of a receipt in its status list (profile sections 3.7 and 5.5, and
//! draft-ietf-oauth-status-list-21 section 8.3).
//!
//! A status list token is evidence of the state of a receipt as of its own `iat` and of nothing later. The check
//! trusts a token only when every signature it carries verifies with a key of the one `status_list_issuers` entry of
//! the trust bundle whose `uri_prefix` starts its `sub` (the bundle refuses prefixes that overlap, so no other entry
//! can speak for the list), and never with a key that has a `revoked_at` or that was not valid at the `iat` of the
//! token. [`verify_status_list_token`] runs the same check without a receipt.

use crate::options::VerifyOptions;
use crate::receipt::{PROFILE, verify};
use crate::report::{Check, CheckStatus, Report, Result3, StatusInfo, StatusState, TRUST_BUNDLE};
use crate::trust::TrustBundle;
use alloc::format;
use alloc::string::{String, ToString};
use alloc::vec::Vec;
use glemo_formats::Code;
use glemo_formats::status_list::{StatusListToken, TokenForm};

const TOKEN: &str = "status_token";
const FRESHNESS: &str = "status_freshness";
const STATE: &str = "status";

/// Checks a status list token without a receipt, and reads the state of entry `idx` when it is given.
///
/// The report holds the check `trust_bundle` (the clock of the bundle), `status_token`, `status_freshness` when the
/// list is stale or expired and, when `idx` is given, `status`; it has no claims and no transparency. Without a
/// receipt there is no URI the `sub` of the token must equal, so `sub` is read and reported, not compared; the keys are
/// still those of the `status_list_issuers` entry whose `uri_prefix` starts it.
///
/// [`Report::status`] names the list whenever the token is authentic, that is, whenever the check `status_token` did
/// not fail: its URI is the `sub` of the token, its `idx` the index that was asked for (`None` without one), its state
/// the state that was read or `unknown`, and its `as_of` the `iat` of the token only when a state was read. It is
/// absent when the token is not authentic. A state is read only with an index, and not from a list that has expired
/// (outside historical mode, unless the entry is final); a call that asks for an index and reads no state is
/// `indeterminate`, and so is a call that reads no state with [`VerifyOptions::require_status`].
///
/// The checks `status_token`, `status_freshness` and `status` are the ones that step 10 of
/// [`verify_receipt`](crate::verify_receipt) gives for the same token, index and options (`now`, `max_skew`,
/// `historical`, `status_max_age`, `accept_suspended` and `require_status`), apart from the comparison of `sub` with a
/// receipt and the rule on a list older than the receipt, which need a receipt. The result is not always the same:
/// whoever asks for an index asks for the state, so an index with no state read (an expired list in operational mode)
/// is `indeterminate` here, while step 10 reports `valid` with `W_STATUS_UNKNOWN` unless `require_status` is set. The
/// function does no I/O and never panics.
#[must_use]
pub fn verify_status_list_token(
    token: &[u8],
    trust_bundle: &TrustBundle,
    idx: Option<u64>,
    opts: &VerifyOptions,
) -> Report {
    let mut checks = Vec::new();
    match trust_bundle.check_clock(opts.now, opts.historical) {
        Ok(None) => checks.push(check(
            TRUST_BUNDLE,
            CheckStatus::Pass,
            None,
            "the trust bundle is current",
        )),
        Ok(Some(code)) => checks.push(check(
            TRUST_BUNDLE,
            CheckStatus::Warn,
            Some(code),
            "the trust bundle has expired and is used as a historical record",
        )),
        Err(error) => {
            checks.push(check(
                TRUST_BUNDLE,
                CheckStatus::Fail,
                Some(error.code),
                error.detail,
            ));
            return report(checks, Result3::Invalid, None);
        }
    }
    let subject = Subject {
        uri: None,
        receipt_iat: None,
    };
    let outcome = evaluate(token, trust_bundle, subject, idx, opts);
    let failed = outcome
        .checks
        .iter()
        .any(|check| check.status == CheckStatus::Fail);
    checks.extend(outcome.checks);
    let wanted = idx.is_some() || opts.require_status;
    let result = if failed {
        Result3::Invalid
    } else if wanted && outcome.read.is_none() {
        Result3::Indeterminate
    } else {
        Result3::Valid
    };
    let status = outcome.sub.map(|uri| match outcome.read {
        Some(read) => StatusInfo {
            state: read.state,
            as_of: Some(read.as_of),
            uri,
            idx: Some(read.idx),
        },
        None => StatusInfo {
            state: StatusState::Unknown,
            as_of: None,
            uri,
            idx,
        },
    });
    report(checks, result, status)
}

fn report(checks: Vec<Check>, result: Result3, status: Option<StatusInfo>) -> Report {
    Report {
        result,
        checks,
        asserted_by: None,
        claims: None,
        status,
        transparency: None,
        profile: PROFILE.to_string(),
    }
}

fn check(id: &str, status: CheckStatus, code: Option<Code>, detail: impl Into<String>) -> Check {
    Check {
        id: id.to_string(),
        status,
        code,
        detail: detail.into(),
    }
}

/// What step 10 knows of the receipt: the URI its `status.status_list` names and the time it was issued.
#[derive(Clone, Copy)]
pub(crate) struct Subject<'a> {
    pub(crate) uri: Option<&'a str>,
    pub(crate) receipt_iat: Option<u64>,
}

/// A state that was read from the list.
pub(crate) struct Read {
    pub(crate) state: StatusState,
    pub(crate) as_of: u64,
    pub(crate) idx: u64,
}

/// The checks of step 10, in order, the `sub` of the token when it is authentic, and the state they read, if any.
pub(crate) struct Outcome {
    pub(crate) checks: Vec<Check>,
    pub(crate) sub: Option<String>,
    pub(crate) read: Option<Read>,
}

/// What the clock says of a token.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Clock {
    /// `iat` is more than `max_skew` seconds after `now`.
    pub(crate) future: bool,
    /// The age, `now - iat`, is more than the limit.
    pub(crate) stale: bool,
    /// `now` is more than `max_skew` seconds after `exp`.
    pub(crate) expired: bool,
    /// `now - iat`, 0 when the token is from the future.
    pub(crate) age: u64,
}

/// The clock rules of a token. Every sum that could overflow is held at `u64::MAX`.
pub(crate) fn clock(now: u64, max_skew: u32, iat: u64, exp: u64, limit: Option<u64>) -> Clock {
    let skew = u64::from(max_skew);
    let age = now.saturating_sub(iat);
    Clock {
        future: iat > now.saturating_add(skew),
        stale: limit.is_some_and(|limit| age > limit),
        expired: now > exp.saturating_add(skew),
        age,
    }
}

/// Whether a list issued at `token_iat` precedes a receipt issued at `receipt_iat` by more than `max_skew`.
pub(crate) fn older(token_iat: u64, receipt_iat: u64, max_skew: u32) -> bool {
    token_iat < receipt_iat.saturating_sub(u64::from(max_skew))
}

struct Accepted {
    token: StatusListToken,
    clock: Clock,
    entry: Option<u8>,
}

/// The limit on the age of a list and what sets it: the option when it is given, the `ttl` of the token otherwise.
fn limit(token: &StatusListToken, opts: &VerifyOptions) -> Option<(u64, &'static str)> {
    opts.status_max_age
        .map(|age| (age, "status_max_age"))
        .or_else(|| token.ttl().map(|ttl| (ttl, "the ttl of the token")))
}

/// Step 10 on `bytes`, which is the status list token, for the entry `idx` when it is given.
pub(crate) fn evaluate(
    bytes: &[u8],
    bundle: &TrustBundle,
    subject: Subject<'_>,
    idx: Option<u64>,
    opts: &VerifyOptions,
) -> Outcome {
    let mut checks = Vec::new();
    let accepted = match authentic(bytes, bundle, subject.uri, idx, opts) {
        Ok(accepted) => accepted,
        Err(detail) => {
            checks.push(check(
                TOKEN,
                CheckStatus::Fail,
                Some(Code::StatusToken),
                detail,
            ));
            return Outcome {
                checks,
                sub: None,
                read: None,
            };
        }
    };
    let sub = accepted.token.sub().to_string();
    let Accepted {
        token,
        clock,
        entry,
    } = accepted;
    checks.push(match token.form() {
        TokenForm::Compact => check(
            TOKEN,
            CheckStatus::Warn,
            Some(Code::StatusClassicalOnly),
            "the status list token is signed with ES256 only, which is not the double signature of the profile",
        ),
        _ => check(
            TOKEN,
            CheckStatus::Pass,
            None,
            "the status list token is signed by ES256 and ML-DSA-65 keys of a status list issuer",
        ),
    });
    if clock.stale || clock.expired {
        let mut reasons = Vec::new();
        if let Some((limit, source)) = limit(&token, opts).filter(|_| clock.stale) {
            reasons.push(format!(
                "the list is {} seconds old and {source} allows {limit}",
                clock.age
            ));
        }
        if clock.expired {
            reasons.push(format!("the token expired at {}", token.exp()));
        }
        checks.push(check(
            FRESHNESS,
            CheckStatus::Warn,
            Some(Code::StatusStale),
            reasons.join("; "),
        ));
    }
    let (Some(idx), Some(entry)) = (idx, entry) else {
        return Outcome {
            checks,
            sub: Some(sub),
            read: None,
        };
    };
    let iat = token.iat();
    if subject
        .receipt_iat
        .is_some_and(|receipt_iat| older(iat, receipt_iat, opts.max_skew))
    {
        checks.push(check(
            STATE,
            CheckStatus::Skipped,
            Some(Code::StatusUnknown),
            "the list was issued before the receipt, so it says nothing of the receipt",
        ));
        return Outcome {
            checks,
            sub: Some(sub),
            read: None,
        };
    }
    let state = StatusState::from_entry(entry);
    let terminal = matches!(state, StatusState::Invalid | StatusState::Consumed);
    if clock.expired && !opts.historical && !terminal {
        checks.push(check(
            STATE,
            CheckStatus::Skipped,
            Some(Code::StatusUnknown),
            "the list has expired, so it says nothing of the state now",
        ));
        return Outcome {
            checks,
            sub: Some(sub),
            read: None,
        };
    }
    checks.push(match state {
        StatusState::Invalid => fail(Code::StatusInvalid, "INVALID", iat),
        StatusState::Consumed => fail(Code::StatusConsumed, "CONSUMED", iat),
        StatusState::Suspended if opts.accept_suspended => check(
            STATE,
            CheckStatus::Warn,
            Some(Code::StatusSuspendedAccepted),
            format!("the entry reads SUSPENDED in the list issued at {iat}, which accept_suspended accepts"),
        ),
        StatusState::Suspended => fail(Code::StatusSuspended, "SUSPENDED", iat),
        _ => check(
            STATE,
            CheckStatus::Pass,
            None,
            format!("the entry reads VALID in the list issued at {iat}: the state as of that date, not the state now"),
        ),
    });
    let read = Read {
        state,
        as_of: iat,
        idx,
    };
    Outcome {
        checks,
        sub: Some(sub),
        read: Some(read),
    }
}

fn fail(code: Code, name: &str, iat: u64) -> Check {
    check(
        STATE,
        CheckStatus::Fail,
        Some(code),
        format!("the entry reads {name} in the list issued at {iat}"),
    )
}

/// Parses the token and decides whether to trust it, and returns the reason it is not trusted.
///
/// The rules run in this order: the form; `sub` equal to the URI of the receipt, when there is one; every signature,
/// in order, by a key of the `status_list_issuers` entry whose `uri_prefix` starts `sub` (the same entry for every
/// signature), of the algorithm of the signature, not revoked and valid at the `iat` of the token; `iat` not after
/// `now` plus the skew; the list inflated, which waits until every signature has verified because an unsigned token
/// must not be able to ask for the work; and the index within the list.
fn authentic(
    bytes: &[u8],
    bundle: &TrustBundle,
    uri: Option<&str>,
    idx: Option<u64>,
    opts: &VerifyOptions,
) -> Result<Accepted, String> {
    let token = StatusListToken::parse(bytes)
        .map_err(|error| format!("not a well-formed status list token: {error}"))?;
    if uri.is_some_and(|uri| token.sub() != uri) {
        return Err("sub is not the uri of the status list that the receipt names".into());
    }
    for (index, signature) in token.signatures().iter().enumerate() {
        let alg = signature.alg();
        let name = alg.as_str();
        let Some(trusted) = bundle.status_key(token.sub(), signature.kid()) else {
            return Err(format!(
                "signature {index} ({name}): the kid {} is not a key of the status list issuer that covers the sub",
                signature.kid()
            ));
        };
        if trusted.entry.alg.known() != Some(&alg) {
            return Err(format!(
                "signature {index}: the algorithm of the key is not {name}"
            ));
        }
        if trusted.entry.revoked_at.is_some() {
            return Err(format!(
                "signature {index}: the key is revoked, and a revoked key never signs a status list"
            ));
        }
        if token.iat() < trusted.entry.nbf || token.iat() > trusted.entry.exp {
            return Err(format!(
                "signature {index}: the key is not valid at the iat of the token"
            ));
        }
        let key = trusted
            .key()
            .map_err(|error| format!("signature {index}: the key cannot be used: {error}"))?;
        verify(alg, key, signature.signing_input(), signature.signature())
            .map_err(|error| format!("signature {index} ({name}) does not verify: {error}"))?;
    }
    let clock = clock(
        opts.now,
        opts.max_skew,
        token.iat(),
        token.exp(),
        limit(&token, opts).map(|(limit, _)| limit),
    );
    if clock.future {
        return Err("iat is in the future beyond the skew".into());
    }
    let list = token
        .inflate()
        .map_err(|error| format!("not a well-formed status list: {error}"))?;
    let entry = idx
        .map(|idx| {
            list.get(idx).ok_or_else(|| {
                format!(
                    "the index {idx} is beyond the {} entries of the list",
                    list.entries()
                )
            })
        })
        .transpose()?;
    Ok(Accepted {
        token,
        clock,
        entry,
    })
}

#[cfg(test)]
mod tests;
