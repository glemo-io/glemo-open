//! Signature verification: public keys from JWK and the `ES256` and `ML-DSA-65` backends.
//!
//! A [`PublicKey`] is built from a JWK ([`PublicKey::from_jwk`]), bound to the protected header of a signature
//! ([`PublicKey::check_header`]) and used by the [`SignatureBackend`] of its algorithm.

mod ed25519;
mod error;
mod es256;
mod jwk;
mod mldsa65;

pub use ed25519::is_ed25519_point;
pub use error::SigError;
pub use es256::Es256;
pub(crate) use jwk::check_declared;
pub use jwk::{PublicKey, thumbprint};
pub use mldsa65::MlDsa65;

/// Verification of the signatures of one algorithm.
pub trait SignatureBackend {
    /// Verifies that `signature` is a signature by `key` over `message`, the JWS signing input of RFC 7515 section 5.1.
    ///
    /// The backend checks the encoding of the signature and rejects the forms the receipt profile does not accept, and
    /// never panics, whatever the input.
    ///
    /// # Errors
    ///
    /// - [`SigError::AlgMismatch`] if `key` is a key of another algorithm.
    /// - [`SigError::HighS`] for an `ES256` signature whose `s` is above half the group order.
    /// - [`SigError::Invalid`] for a signature that is malformed, out of range or does not verify.
    fn verify(&self, key: &PublicKey, message: &[u8], signature: &[u8]) -> Result<(), SigError>;
}
