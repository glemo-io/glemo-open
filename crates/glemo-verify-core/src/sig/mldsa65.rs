use super::jwk::Material;
use super::{PublicKey, SigError, SignatureBackend};
use ml_dsa::{MlDsa65 as Params, Signature};

/// `ML-DSA-65`: pure ML-DSA of FIPS 204 Algorithm 3 with the empty context, as RFC 9964 section 5 assigns it to the
/// JOSE algorithm.
///
/// The signature must be the 3309 bytes of FIPS 204 Table 2 and decode as FIPS 204 Algorithm 27. HashML-DSA and a
/// non-empty context are not supported.
///
/// Decoding the public key and verifying a signature take less than 96 KiB of stack in an optimized build on
/// `x86_64`, about 64 KiB measured: the large values are kept on the heap. The test `stack` guards the figure.
#[derive(Clone, Copy, Debug, Default)]
pub struct MlDsa65;

impl SignatureBackend for MlDsa65 {
    fn verify(&self, key: &PublicKey, message: &[u8], signature: &[u8]) -> Result<(), SigError> {
        let Material::MlDsa65(key) = &key.material else {
            return Err(SigError::AlgMismatch);
        };
        let signature = Signature::<Params>::try_from(signature).map_err(|_| SigError::Invalid)?;
        if key.verify_with_context(message, &[], &signature) {
            Ok(())
        } else {
            Err(SigError::Invalid)
        }
    }
}
