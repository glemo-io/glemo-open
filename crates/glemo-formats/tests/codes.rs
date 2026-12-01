//! The registry of error and warning codes of profile Appendix A.7 is complete, spelled exactly, and split into
//! fatal and warning codes by prefix.

extern crate alloc;

use alloc::collections::BTreeSet;
use glemo_formats::status_list::StatusTokenReason;
use glemo_formats::{Code, FormatError};

const FATAL: [&str; 71] = [
    "E_DECISION_SIG_INVALID",
    "E_PARSE",
    "E_SIZE",
    "E_TYP",
    "E_ALG_NOT_ALLOWED",
    "E_ALG_MISMATCH",
    "E_HEADER_FORBIDDEN",
    "E_CRIT_UNSUPPORTED",
    "E_CANON",
    "E_PROFILE_UNSUPPORTED",
    "E_HASH_ALG",
    "E_SCHEMA",
    "E_ENUM_UNKNOWN",
    "E_REASON_REQUIRED",
    "E_TRUST_LEVEL_INCONSISTENT",
    "E_ATTESTOR_SET",
    "E_SIG_POLICY_UNMET",
    "E_SIG_UNEXPECTED",
    "E_KEY_UNKNOWN",
    "E_KEY_NOT_VALID_AT_IAT",
    "E_KEY_REVOKED",
    "E_SIG_INVALID",
    "E_SIG_HIGH_S",
    "E_TIME_IAT_FUTURE",
    "E_TIME_NBF",
    "E_TIME_EXP",
    "E_DISCLOSURE_DIGEST",
    "E_DISCLOSURE_COLLISION",
    "E_KB_REQUIRED",
    "E_KB_JWT",
    "E_STATUS_INVALID",
    "E_STATUS_SUSPENDED",
    "E_STATUS_CONSUMED",
    "E_STATUS_TOKEN",
    "E_INCLUSION",
    "E_INCLUSION_SIG",
    "E_INCLUSION_ROOT",
    "E_CHECKPOINT_SIG",
    "E_CHECKPOINT_WITNESS",
    "E_CONSISTENCY",
    "E_ATTESTATION_HASH",
    "E_ATTESTATION_SIG",
    "E_SELECTOR_MISMATCH",
    "E_TEE_MEASUREMENT",
    "E_TEE_DEBUG",
    "E_SCT_COUNT",
    "E_POLICY_HASH",
    "E_REEXEC_MISMATCH",
    "E_NULLIFIER_PROOF",
    "E_NULLIFIER_ROOT",
    "E_AD_REQUIRED",
    "E_AGENT_BINDING",
    "E_ATTENUATION",
    "E_MANDATE_DEPTH",
    "E_HOLDER_AUTH_MISMATCH",
    "E_FACTS_UNMET",
    "E_ACTION_OUT_OF_SCOPE",
    "E_REPLAY",
    "E_DECISION_SIGNER_POLICY",
    "E_DECISION_SIGNER_MISMATCH",
    "E_DECISION_SIGNER_MISSING",
    "E_DECISION_KEY_UNKNOWN",
    "E_DECISION_KEY_NOT_VALID_AT_IAT",
    "E_ISSUER_SCOPE",
    "E_AD_TYPE_NOT_OFFERED",
    "E_STAGE_NOT_ENABLED",
    "E_STATUS_EVIDENCE",
    "E_TERMS_MISMATCH",
    "E_PAYEE_CHECK_REQUIRED",
    "E_DISCLOSURE_EXCESS",
    "E_REVOKED_BEFORE_CONSUME",
];

const WARNINGS: [&str; 17] = [
    "W_EXPIRED",
    "W_KEY_REVOKED_AFTER_IAT",
    "W_COSIGNER_MISSING",
    "W_COSIGNER_INVALID",
    "W_SALT_SHORT",
    "W_STATUS_STALE",
    "W_STATUS_UNKNOWN",
    "W_STATUS_CLASSICAL_ONLY",
    "W_STATUS_SUSPENDED",
    "W_INCLUSION_UNKNOWN",
    "W_WITNESS_INVALID",
    "W_PREV_MISMATCH",
    "W_BUNDLE_EXPIRED",
    "W_CLASSICAL_DEPRECATED",
    "W_LEGACY_TYP",
    "W_MODE_ISSUER_VERDICT",
    "W_LEGACY_AP2_TYPE",
];

#[test]
fn registry_lists_every_code_of_appendix_a7_in_order() {
    let expected: Vec<&str> = FATAL.iter().chain(&WARNINGS).copied().collect();
    let actual: Vec<&str> = Code::ALL.iter().map(|code| code.as_str()).collect();
    assert_eq!(actual, expected);
}

#[test]
fn code_names_are_unique() {
    let names: BTreeSet<&str> = Code::ALL.iter().map(|code| code.as_str()).collect();
    assert_eq!(names.len(), Code::ALL.len());
}

#[test]
fn only_codes_with_the_w_prefix_are_warnings() {
    for code in Code::ALL {
        assert_eq!(code.is_warning(), code.as_str().starts_with("W_"), "{code}");
        assert!(
            code.as_str().starts_with("E_") || code.as_str().starts_with("W_"),
            "{code}"
        );
    }
}

#[test]
fn display_is_the_registry_name() {
    for code in Code::ALL {
        assert_eq!(code.to_string(), code.as_str());
    }
    assert_eq!(Code::AlgNotAllowed.to_string(), "E_ALG_NOT_ALLOWED");
}

#[test]
fn format_errors_map_to_the_code_of_the_step_that_rejects_them() {
    for (error, code) in [
        (FormatError::Base64, Code::Parse),
        (FormatError::Json, Code::Parse),
        (FormatError::DuplicateKey, Code::Parse),
        (FormatError::NotInteger, Code::Canon),
        (FormatError::IntegerRange, Code::Canon),
        (FormatError::NotCanonical, Code::Canon),
        (FormatError::Parse, Code::Parse),
        (FormatError::Size, Code::Size),
        (FormatError::Typ, Code::Typ),
        (FormatError::AlgNotAllowed, Code::AlgNotAllowed),
        (FormatError::HeaderForbidden, Code::HeaderForbidden),
        (FormatError::CritUnsupported, Code::CritUnsupported),
        (
            FormatError::StatusToken(StatusTokenReason::Bits),
            Code::StatusToken,
        ),
    ] {
        assert_eq!(error.code(), code, "{error:?}");
    }
}

#[test]
fn the_warning_for_an_accepted_suspended_receipt_follows_the_other_status_warnings() {
    let names: Vec<&str> = Code::ALL.iter().map(|code| code.as_str()).collect();
    let suspended = names
        .iter()
        .position(|name| *name == "W_STATUS_SUSPENDED")
        .expect("W_STATUS_SUSPENDED is in the registry");
    assert_eq!(names[suspended - 1], "W_STATUS_CLASSICAL_ONLY");
    assert_eq!(names[suspended + 1], "W_INCLUSION_UNKNOWN");
    assert!(Code::ALL[suspended].is_warning());
    assert_eq!(WARNINGS.len(), 17);
    assert_eq!(FATAL.len(), 71);
    assert_eq!(Code::ALL.len(), 88);
}
