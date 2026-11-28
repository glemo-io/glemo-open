use super::scalar;
use crate::FormatError;
use crate::base64url;
use alloc::string::String;
use base64ct::{Base64UrlUnpadded, Encoding};

/// A SHA-256 value, written as 32 bytes in canonical unpadded base64url (profile section 1.2).
///
/// Key identifiers, which are JWK thumbprints of the same size, are kept as the text they were written in.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Digest([u8; 32]);

impl Digest {
    /// Decodes `text` as the canonical unpadded base64url of exactly 32 bytes.
    ///
    /// # Errors
    ///
    /// Returns [`FormatError::Base64`] for any other text.
    pub fn from_base64url(text: &str) -> Result<Self, FormatError> {
        let bytes = base64url::decode(text)?;
        <[u8; 32]>::try_from(bytes)
            .map(Self)
            .map_err(|_| FormatError::Base64)
    }

    /// The 32 bytes.
    #[must_use]
    pub const fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }

    /// The canonical unpadded base64url text.
    #[must_use]
    pub fn to_base64url(&self) -> String {
        Base64UrlUnpadded::encode_string(&self.0)
    }
}

/// A calendar date in the RFC 3339 `full-date` form `YYYY-MM-DD`, ordered chronologically.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Date {
    year: u16,
    month: u8,
    day: u8,
}

impl Date {
    /// A date in the proleptic Gregorian calendar with a year from 0 to 9999, or `None` if it does not exist.
    #[must_use]
    pub fn new(year: u16, month: u8, day: u8) -> Option<Self> {
        let leap =
            year.rem_euclid(4) == 0 && (year.rem_euclid(100) != 0 || year.rem_euclid(400) == 0);
        let length = match month {
            1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
            4 | 6 | 9 | 11 => 30,
            2 if leap => 29,
            2 => 28,
            _ => return None,
        };
        (year <= 9999 && (1..=length).contains(&day)).then_some(Self { year, month, day })
    }

    /// The year, 0 to 9999.
    #[must_use]
    pub const fn year(self) -> u16 {
        self.year
    }

    /// The month, 1 to 12.
    #[must_use]
    pub const fn month(self) -> u8 {
        self.month
    }

    /// The day of the month, starting at 1.
    #[must_use]
    pub const fn day(self) -> u8 {
        self.day
    }

    pub(super) fn parse(text: &str) -> Option<Self> {
        let bytes = text.as_bytes();
        let [y @ .., b'-', m1, m2, b'-', d1, d2] = bytes else {
            return None;
        };
        if y.len() != 4 {
            return None;
        }
        let year = number(y)?;
        let month = number(&[*m1, *m2])?;
        let day = number(&[*d1, *d2])?;
        Self::new(
            u16::try_from(year).ok()?,
            u8::try_from(month).ok()?,
            u8::try_from(day).ok()?,
        )
    }
}

fn number(digits: &[u8]) -> Option<u32> {
    digits.iter().try_fold(0_u32, |acc, &byte| {
        byte.is_ascii_digit()
            .then(|| acc * 10 + u32::from(byte - b'0'))
    })
}

/// The `profile` claim, `glemo-receipt/MAJOR.MINOR` (profile section 1.4).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[non_exhaustive]
pub struct Profile {
    /// The major version, always 1 for a receipt this crate accepts.
    pub major: u32,
    /// The minor version; a higher minor than the one implemented is accepted.
    pub minor: u32,
}

impl Profile {
    pub(super) fn parse(text: &str) -> Option<Self> {
        let (major, minor) = text.strip_prefix("glemo-receipt/")?.split_once('.')?;
        if scalar::is_version_part(major) && scalar::is_version_part(minor) {
            Some(Self {
                major: major.parse().ok()?,
                minor: minor.parse().ok()?,
            })
        } else {
            None
        }
    }
}

macro_rules! string_enum {
    ($(#[$meta:meta])* $name:ident { $($variant:ident => $text:literal,)+ }) => {
        $(#[$meta])*
        #[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
        #[non_exhaustive]
        pub enum $name {
            $(
                #[doc = concat!("`", $text, "`.")]
                $variant,
            )+
        }

        impl $name {
            /// The exact text used in the payload.
            #[must_use]
            pub const fn as_str(self) -> &'static str {
                match self {
                    $(Self::$variant => $text,)+
                }
            }

            pub(super) fn from_text(text: &str) -> Option<Self> {
                match text {
                    $($text => Some(Self::$variant),)+
                    _ => None,
                }
            }
        }
    };
}

string_enum! {
    /// The `kind` claim (profile section 2.4).
    Kind {
        Decision => "decision",
        Authorization => "authorization",
    }
}

string_enum! {
    /// `decision.outcome` (profile section 2.5.3).
    Outcome {
        Met => "MET",
        NotMet => "NOT_MET",
        NotCheckable => "NOT_CHECKABLE",
    }
}

string_enum! {
    /// `decision.mode` (profile section 2.5.3).
    DecisionMode {
        Evidence => "evidence",
        ClientRuntime => "client_runtime",
        IssuerVerdict => "issuer_verdict",
    }
}

string_enum! {
    /// `evidence[].attestation_mode` (profile section 2.5.1).
    AttestationMode {
        TwoAttestor => "two-attestor",
        Proxy => "proxy",
        Api => "api",
        Dkim => "dkim",
    }
}

string_enum! {
    /// `evidence[].trust_level` (profile sections 2.5.1 and 2.6.5).
    TrustLevel {
        Cryptographic => "cryptographic",
        TeeIntegrity => "tee-integrity",
        Operational => "operational",
    }
}

string_enum! {
    /// `evidence[].attestors[].role` (profile section 2.5.1).
    AttestorRole {
        K => "K",
        T => "T",
        Proxy => "proxy",
        Fetcher => "fetcher",
        DkimVerifier => "dkim-verifier",
    }
}

string_enum! {
    /// `nullifiers[].proof_kind` (profile section 2.5.5).
    ProofKind {
        Inserted => "inserted",
        NonMember => "non-member",
    }
}

string_enum! {
    /// `mandate.status_evidence[].via` (profile section 2.5.4).
    StatusVia {
        Tsl => "tsl",
        Ssf => "ssf",
    }
}

string_enum! {
    /// `payee_check.result` (profile section 2.5.9).
    PayeeResult {
        Match => "match",
        CloseMatch => "close_match",
        NoMatch => "no_match",
        NotAvailable => "not_available",
    }
}

string_enum! {
    /// `sig_policy.cosigners[].role` (profile section 2.5.8).
    CosignerRole {
        Bank => "bank",
        Executor => "executor",
        Auditor => "auditor",
        CoVerifier => "co-verifier",
    }
}

string_enum! {
    /// An entry of `sig_policy.issuer_scope` (profile section 2.5.8).
    ScopeClaim {
        Header => "header",
        Evidence => "evidence",
        Policy => "policy",
        Nullifiers => "nullifiers",
        Status => "status",
        Sub => "sub",
        Aud => "aud",
        Decision => "decision",
    }
}

impl AttestationMode {
    /// Whether the table of profile section 2.6.5 lets a receipt of this mode declare `level`.
    #[must_use]
    pub const fn permits(self, level: TrustLevel) -> bool {
        matches!(
            (self, level),
            (Self::TwoAttestor, TrustLevel::TeeIntegrity)
                | (Self::Proxy | Self::Api, TrustLevel::Operational)
                | (
                    Self::Dkim,
                    TrustLevel::Cryptographic | TrustLevel::Operational
                )
        )
    }

    /// The role of the single attestor of the modes other than `two-attestor`.
    pub(super) const fn sole_role(self) -> Option<AttestorRole> {
        match self {
            Self::TwoAttestor => None,
            Self::Proxy => Some(AttestorRole::Proxy),
            Self::Api => Some(AttestorRole::Fetcher),
            Self::Dkim => Some(AttestorRole::DkimVerifier),
        }
    }
}
