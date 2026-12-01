use crate::kb_jwt::KbJwtReason;
use crate::status_list::StatusTokenReason;
use core::fmt;

/// Why a byte string or text was rejected.
///
/// Every variant is a rejection by a strict parser; none is recoverable by retrying with the same input.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum FormatError {
    /// The text is not the canonical unpadded base64url encoding of a byte string.
    Base64,
    /// The bytes are not well-formed JSON text: syntax, UTF-8, surrogates or nesting depth.
    Json,
    /// An object holds two members whose names are equal after unescaping.
    DuplicateKey,
    /// A number is not a plain integer: it has a fraction, an exponent, is negative zero or exceeds 64 bits.
    NotInteger,
    /// An integer has an absolute value of 2^53 or more.
    IntegerRange,
    /// The bytes are valid JSON but differ from the RFC 8785 serialization of the value they parse to.
    NotCanonical,
    /// A receipt envelope lacks the structure of JWS JSON General Serialization that profile section 3.2 step 1 requires.
    Parse,
    /// A receipt envelope is larger than [`MAX_ENVELOPE_BYTES`](crate::envelope::MAX_ENVELOPE_BYTES).
    Size,
    /// A protected header has a `typ` or `cty` other than the fixed receipt values.
    Typ,
    /// A protected header has an `alg` outside the closed list of profile section 3.1.2.
    AlgNotAllowed,
    /// A header, protected or not, carries `x5c`, `jku` or `jwk`.
    HeaderForbidden,
    /// A protected header lists a critical parameter this implementation does not understand, or an unprotected
    /// header carries `crit`.
    CritUnsupported,
    /// A Key Binding JWT is malformed or does not meet RFC 9901 section 4.3 as the profile reads it; the reason says
    /// which rule it breaks.
    KbJwt(KbJwtReason),
    /// A status list token is malformed or does not meet the profile's rules for one; the reason says which rule it
    /// breaks.
    StatusToken(StatusTokenReason),
}

impl FormatError {
    /// The registry code that profile section 3.2 reports for this rejection.
    ///
    /// Errors that a strict parser raises while reading the envelope or the payload text are reported as
    /// [`Code::Parse`], except that a number outside the integer range of section 1.6 is [`Code::Canon`], as
    /// vectors C-003 and C-004 require. Every rejection of a Key Binding JWT is [`Code::KbJwt`], profile section 3.4,
    /// and every rejection of a status list token is [`Code::StatusToken`], profile section 5.5.
    #[must_use]
    pub const fn code(self) -> Code {
        match self {
            Self::Base64 | Self::Json | Self::DuplicateKey | Self::Parse => Code::Parse,
            Self::NotInteger | Self::IntegerRange | Self::NotCanonical => Code::Canon,
            Self::Size => Code::Size,
            Self::Typ => Code::Typ,
            Self::AlgNotAllowed => Code::AlgNotAllowed,
            Self::HeaderForbidden => Code::HeaderForbidden,
            Self::CritUnsupported => Code::CritUnsupported,
            Self::KbJwt(_) => Code::KbJwt,
            Self::StatusToken(_) => Code::StatusToken,
        }
    }
}

impl FormatError {
    pub(crate) const fn message(self) -> &'static str {
        match self {
            Self::Base64 => "not canonical unpadded base64url",
            Self::Json => "malformed JSON",
            Self::DuplicateKey => "duplicate object key",
            Self::NotInteger => "number is not an integer",
            Self::IntegerRange => "integer outside the range -(2^53 - 1) to 2^53 - 1",
            Self::NotCanonical => "JSON is not in RFC 8785 canonical form",
            Self::Parse => "not a JWS JSON General Serialization object",
            Self::Size => "object is larger than 256 KiB",
            Self::Typ => "protected header typ or cty is not the receipt value",
            Self::AlgNotAllowed => "protected header alg is not in the closed list",
            Self::HeaderForbidden => "a header carries x5c, jku or jwk",
            Self::CritUnsupported => "a header carries a crit member the profile does not accept",
            Self::KbJwt(reason) => reason.message(),
            Self::StatusToken(reason) => reason.message(),
        }
    }
}

impl fmt::Display for FormatError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.message())
    }
}

impl core::error::Error for FormatError {}

macro_rules! registry {
    ($($variant:ident => $name:literal,)*) => {
        /// A code of the registry in profile Appendix A.7.
        ///
        /// Codes with the `E_` prefix are fatal; codes with the `W_` prefix are warnings. The variants are the
        /// registry names without the prefix, in the order of the appendix.
        #[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
        #[non_exhaustive]
        pub enum Code {
            $(
                #[doc = concat!("`", $name, "`.")]
                $variant,
            )*
        }

        impl Code {
            /// Every code of the registry, fatal codes first, in the order of the appendix.
            pub const ALL: &'static [Self] = &[$(Self::$variant,)*];

            /// The exact registry name, such as `E_PARSE`.
            #[must_use]
            pub const fn as_str(self) -> &'static str {
                match self {
                    $(Self::$variant => $name,)*
                }
            }
        }
    };
}

registry! {
    DecisionSigInvalid => "E_DECISION_SIG_INVALID",
    Parse => "E_PARSE",
    Size => "E_SIZE",
    Typ => "E_TYP",
    AlgNotAllowed => "E_ALG_NOT_ALLOWED",
    AlgMismatch => "E_ALG_MISMATCH",
    HeaderForbidden => "E_HEADER_FORBIDDEN",
    CritUnsupported => "E_CRIT_UNSUPPORTED",
    Canon => "E_CANON",
    ProfileUnsupported => "E_PROFILE_UNSUPPORTED",
    HashAlg => "E_HASH_ALG",
    Schema => "E_SCHEMA",
    EnumUnknown => "E_ENUM_UNKNOWN",
    ReasonRequired => "E_REASON_REQUIRED",
    TrustLevelInconsistent => "E_TRUST_LEVEL_INCONSISTENT",
    AttestorSet => "E_ATTESTOR_SET",
    SigPolicyUnmet => "E_SIG_POLICY_UNMET",
    SigUnexpected => "E_SIG_UNEXPECTED",
    KeyUnknown => "E_KEY_UNKNOWN",
    KeyNotValidAtIat => "E_KEY_NOT_VALID_AT_IAT",
    KeyRevoked => "E_KEY_REVOKED",
    SigInvalid => "E_SIG_INVALID",
    SigHighS => "E_SIG_HIGH_S",
    TimeIatFuture => "E_TIME_IAT_FUTURE",
    TimeNbf => "E_TIME_NBF",
    TimeExp => "E_TIME_EXP",
    DisclosureDigest => "E_DISCLOSURE_DIGEST",
    DisclosureCollision => "E_DISCLOSURE_COLLISION",
    KbRequired => "E_KB_REQUIRED",
    KbJwt => "E_KB_JWT",
    StatusInvalid => "E_STATUS_INVALID",
    StatusSuspended => "E_STATUS_SUSPENDED",
    StatusConsumed => "E_STATUS_CONSUMED",
    StatusToken => "E_STATUS_TOKEN",
    Inclusion => "E_INCLUSION",
    InclusionSig => "E_INCLUSION_SIG",
    InclusionRoot => "E_INCLUSION_ROOT",
    CheckpointSig => "E_CHECKPOINT_SIG",
    CheckpointWitness => "E_CHECKPOINT_WITNESS",
    Consistency => "E_CONSISTENCY",
    AttestationHash => "E_ATTESTATION_HASH",
    AttestationSig => "E_ATTESTATION_SIG",
    SelectorMismatch => "E_SELECTOR_MISMATCH",
    TeeMeasurement => "E_TEE_MEASUREMENT",
    TeeDebug => "E_TEE_DEBUG",
    SctCount => "E_SCT_COUNT",
    PolicyHash => "E_POLICY_HASH",
    ReexecMismatch => "E_REEXEC_MISMATCH",
    NullifierProof => "E_NULLIFIER_PROOF",
    NullifierRoot => "E_NULLIFIER_ROOT",
    AdRequired => "E_AD_REQUIRED",
    AgentBinding => "E_AGENT_BINDING",
    Attenuation => "E_ATTENUATION",
    MandateDepth => "E_MANDATE_DEPTH",
    HolderAuthMismatch => "E_HOLDER_AUTH_MISMATCH",
    FactsUnmet => "E_FACTS_UNMET",
    ActionOutOfScope => "E_ACTION_OUT_OF_SCOPE",
    Replay => "E_REPLAY",
    DecisionSignerPolicy => "E_DECISION_SIGNER_POLICY",
    DecisionSignerMismatch => "E_DECISION_SIGNER_MISMATCH",
    DecisionSignerMissing => "E_DECISION_SIGNER_MISSING",
    DecisionKeyUnknown => "E_DECISION_KEY_UNKNOWN",
    DecisionKeyNotValidAtIat => "E_DECISION_KEY_NOT_VALID_AT_IAT",
    IssuerScope => "E_ISSUER_SCOPE",
    AdTypeNotOffered => "E_AD_TYPE_NOT_OFFERED",
    StageNotEnabled => "E_STAGE_NOT_ENABLED",
    StatusEvidence => "E_STATUS_EVIDENCE",
    TermsMismatch => "E_TERMS_MISMATCH",
    PayeeCheckRequired => "E_PAYEE_CHECK_REQUIRED",
    DisclosureExcess => "E_DISCLOSURE_EXCESS",
    RevokedBeforeConsume => "E_REVOKED_BEFORE_CONSUME",
    Expired => "W_EXPIRED",
    KeyRevokedAfterIat => "W_KEY_REVOKED_AFTER_IAT",
    CosignerMissing => "W_COSIGNER_MISSING",
    CosignerInvalid => "W_COSIGNER_INVALID",
    SaltShort => "W_SALT_SHORT",
    StatusStale => "W_STATUS_STALE",
    StatusUnknown => "W_STATUS_UNKNOWN",
    StatusClassicalOnly => "W_STATUS_CLASSICAL_ONLY",
    StatusSuspendedAccepted => "W_STATUS_SUSPENDED",
    InclusionUnknown => "W_INCLUSION_UNKNOWN",
    WitnessInvalid => "W_WITNESS_INVALID",
    PrevMismatch => "W_PREV_MISMATCH",
    BundleExpired => "W_BUNDLE_EXPIRED",
    ClassicalDeprecated => "W_CLASSICAL_DEPRECATED",
    LegacyTyp => "W_LEGACY_TYP",
    ModeIssuerVerdict => "W_MODE_ISSUER_VERDICT",
    LegacyAp2Type => "W_LEGACY_AP2_TYPE",
}

impl Code {
    /// Whether this is a warning (`W_` prefix) rather than a fatal error (`E_` prefix).
    #[must_use]
    pub const fn is_warning(self) -> bool {
        matches!(self.as_str().as_bytes(), [b'W', ..])
    }
}

impl fmt::Display for Code {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}
