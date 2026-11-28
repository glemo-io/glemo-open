use super::jwk::Material;
use super::{PublicKey, SigError, SignatureBackend};
use p256::ecdsa::Signature;
use p256::ecdsa::signature::Verifier;

/// `ES256`: ECDSA over P-256 with SHA-256, signatures as `r || s` (RFC 7518 section 3.4).
///
/// Profile section 3.2 step 6 applies on top of RFC 7518: `r` and `s` must be in `[1, n - 1]`, and `s` must be in low
/// form, at most `(n - 1) / 2`. A DER signature is rejected by its length.
#[derive(Clone, Copy, Debug, Default)]
pub struct Es256;

impl SignatureBackend for Es256 {
    fn verify(&self, key: &PublicKey, message: &[u8], signature: &[u8]) -> Result<(), SigError> {
        let Material::Es256(key) = &key.material else {
            return Err(SigError::AlgMismatch);
        };
        let signature = decode(signature)?;
        key.verify(message, &signature)
            .map_err(|_| SigError::Invalid)
    }
}

/// Reads `r || s` and applies the rules of the profile that come before the curve arithmetic.
pub(super) fn decode(signature: &[u8]) -> Result<Signature, SigError> {
    let signature = Signature::from_slice(signature).map_err(|_| SigError::Invalid)?;
    if signature.normalize_s() != signature {
        return Err(SigError::HighS);
    }
    Ok(signature)
}

#[cfg(kani)]
mod kani;
