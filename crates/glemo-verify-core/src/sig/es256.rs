use super::jwk::Material;
use super::{PublicKey, SigError, SignatureBackend};
use p256::ecdsa::Signature;
use p256::ecdsa::signature::Verifier;

/// `ES256`: ECDSA over P-256 with SHA-256, signatures as `r || s` (RFC 7518 section 3.4).
///
/// Profile section 3.2 step 6 applies on top of RFC 7518: `r` and `s` must be in `[1, n - 1]`, and `s` must be in low
/// form, at most `(n - 1) / 2`. A DER signature is rejected by its length.
///
/// The one lenient form, which also accepts a high `s`, is reserved to the Key Binding JWT of a holder and is not part
/// of the public API:
///
/// ```compile_fail,E0624
/// use glemo_verify_core::sig::{Es256, PublicKey};
///
/// fn lenient(key: &PublicKey) {
///     let _ = Es256.verify_allowing_high_s(key, b"message", &[0; 64]);
/// }
/// ```
#[derive(Clone, Copy, Debug, Default)]
pub struct Es256;

impl SignatureBackend for Es256 {
    fn verify(&self, key: &PublicKey, message: &[u8], signature: &[u8]) -> Result<(), SigError> {
        verify_with(key, message, signature, decode)
    }
}

fn verify_with(
    key: &PublicKey,
    message: &[u8],
    signature: &[u8],
    read: fn(&[u8]) -> Result<Signature, SigError>,
) -> Result<(), SigError> {
    let Material::Es256(key) = &key.material else {
        return Err(SigError::AlgMismatch);
    };
    let signature = read(signature)?;
    key.verify(message, &signature)
        .map_err(|_| SigError::Invalid)
}

impl Es256 {
    /// Verifies an `ES256` signature as [`SignatureBackend::verify`] does, except that it also accepts a signature
    /// whose `s` is above half the group order.
    ///
    /// Only the signature of a Key Binding JWT is verified this way: its signer is the holder, whose key often lives in
    /// a wallet or a key management service that does not normalize `s`, and RFC 7515 does not forbid the high form.
    /// The signatures of an issuer, a decision signer or a cosigner must go through [`SignatureBackend::verify`], which
    /// rejects it. `r` and `s` must still be in `[1, n - 1]` and the signature must be 64 bytes.
    ///
    /// # Errors
    ///
    /// - [`SigError::AlgMismatch`] if `key` is a key of another algorithm.
    /// - [`SigError::Invalid`] for a signature that is malformed, out of range or does not verify.
    pub(crate) fn verify_allowing_high_s(
        self,
        key: &PublicKey,
        message: &[u8],
        signature: &[u8],
    ) -> Result<(), SigError> {
        verify_with(key, message, signature, decode_any_s)
    }
}

fn decode_any_s(signature: &[u8]) -> Result<Signature, SigError> {
    Signature::from_slice(signature).map_err(|_| SigError::Invalid)
}

/// Reads `r || s` and applies the rules of the profile that come before the curve arithmetic.
pub(super) fn decode(signature: &[u8]) -> Result<Signature, SigError> {
    let signature = decode_any_s(signature)?;
    if signature.normalize_s() != signature {
        return Err(SigError::HighS);
    }
    Ok(signature)
}

#[cfg(kani)]
mod kani;

#[cfg(test)]
mod tests;
