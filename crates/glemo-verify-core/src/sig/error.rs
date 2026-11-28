use core::fmt;
use glemo_formats::Code;

/// Why a key or a signature was rejected.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum SigError {
    /// The JWK is not a well-formed public key: a member is missing or has the wrong type or encoding, a length is
    /// wrong, or the point is not on the curve.
    KeyMalformed,
    /// The JWK is well-formed but of a key type or curve that this verifier does not implement.
    KeyUnsupported,
    /// The JWK carries private key material.
    KeyPrivate,
    /// The JWK declares a `use` or `key_ops` that excludes verification.
    KeyUse,
    /// The `alg` differs from the one the key or the backend works with: a JWK `alg` that is not the algorithm of its
    /// key type, or a signature header `alg` that is not the algorithm of the key or of the backend.
    AlgMismatch,
    /// The `kid` is not the RFC 7638 thumbprint of the key.
    KidMismatch,
    /// The signature is malformed, out of range, or does not verify.
    Invalid,
    /// The `ES256` signature has `s` above half the group order, which the receipt profile rejects.
    HighS,
}

impl SigError {
    /// The registry code that profile section 3.2 reports for this rejection.
    ///
    /// A key that cannot be used cannot be resolved, so every key error is [`Code::KeyUnknown`].
    #[must_use]
    pub const fn code(self) -> Code {
        match self {
            Self::KeyMalformed
            | Self::KeyUnsupported
            | Self::KeyPrivate
            | Self::KeyUse
            | Self::KidMismatch => Code::KeyUnknown,
            Self::AlgMismatch => Code::AlgMismatch,
            Self::Invalid => Code::SigInvalid,
            Self::HighS => Code::SigHighS,
        }
    }

    const fn message(self) -> &'static str {
        match self {
            Self::KeyMalformed => "not a well-formed public key",
            Self::KeyUnsupported => "key type or curve not supported",
            Self::KeyPrivate => "the key carries private key material",
            Self::KeyUse => "the key is not for signature verification",
            Self::AlgMismatch => {
                "the algorithm of the key differs from the algorithm of the signature"
            }
            Self::KidMismatch => "the kid is not the thumbprint of the key",
            Self::Invalid => "invalid signature",
            Self::HighS => "ES256 signature with s above half the group order",
        }
    }
}

impl fmt::Display for SigError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.message())
    }
}

impl core::error::Error for SigError {}
