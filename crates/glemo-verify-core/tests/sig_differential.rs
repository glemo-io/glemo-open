//! ML-DSA-65 differential tests (RustCrypto `ml-dsa` against `fips204`) and robustness of both backends on arbitrary input.

mod common;

use common::{akp_jwk, fips204_verifies, jwk, rustcrypto_verifies};
use fips204::ml_dsa_65;
use fips204::traits::{KeyGen, SerDes, Signer};
use glemo_verify_core::sig::{Es256, MlDsa65, PublicKey, SigError, SignatureBackend};
use ml_dsa::{Keypair, MlDsa65 as Params, SigningKey};
use proptest::prelude::*;

const SIGNATURE_LEN: usize = 3309;

struct Fixture {
    public: Vec<u8>,
    key: PublicKey,
    message: Vec<u8>,
    signature: Vec<u8>,
}

fn fixture(seed: u8, message: &[u8]) -> Fixture {
    let seed_bytes = [seed; 32];
    let (fips_public, fips_private) = ml_dsa_65::KG::keygen_from_seed(&seed_bytes);
    let signing = SigningKey::<Params>::from_seed(&seed_bytes.into());
    let public = signing.verifying_key().encode();
    assert_eq!(
        public.as_slice(),
        fips_public.clone().into_bytes().as_slice(),
        "both implementations derive the same public key from seed {seed}"
    );

    let signature = signing
        .expanded_key()
        .sign_deterministic(message, &[])
        .expect("an empty context is valid")
        .encode();
    let fips_signature = fips_private
        .try_sign_with_seed(&[0u8; 32], message, &[])
        .expect("an empty context is valid");
    assert_eq!(
        signature.as_slice(),
        fips_signature.as_slice(),
        "both implementations produce the same deterministic signature for seed {seed}"
    );

    let public = public.as_slice().to_vec();
    Fixture {
        key: PublicKey::from_jwk(&akp_jwk("ML-DSA-65", &public)).expect("a 1952 byte key"),
        public,
        message: message.to_vec(),
        signature: signature.as_slice().to_vec(),
    }
}

/// Every implementation must give the same verdict, and ours is `Ok` exactly when both libraries accept with the empty context.
fn assert_agree(
    public: &[u8],
    key: &PublicKey,
    message: &[u8],
    signature: &[u8],
    what: &str,
) -> bool {
    let rustcrypto = rustcrypto_verifies(public, message, &[], signature);
    let fips = fips204_verifies(public, message, &[], signature);
    assert_eq!(rustcrypto, fips, "the libraries disagree: {what}");
    let ours = MlDsa65.verify(key, message, signature);
    assert_eq!(ours.is_ok(), rustcrypto, "the backend disagrees: {what}");
    if !rustcrypto {
        assert_eq!(ours, Err(SigError::Invalid), "{what}");
    }
    rustcrypto
}

#[test]
fn mldsa_backends_agree() {
    let long: Vec<u8> = (0..5000u32)
        .map(|n| u8::try_from(n & 0xff).expect("below 256"))
        .collect();
    for (seed, message) in [
        (0u8, &b""[..]),
        (1, b"glemo receipt signing input"),
        (0xa5, &long[..]),
        (0xff, &[0u8][..]),
    ] {
        let case = fixture(seed, message);
        assert!(assert_agree(
            &case.public,
            &case.key,
            &case.message,
            &case.signature,
            "the signature itself"
        ));

        for index in (0..SIGNATURE_LEN).step_by(53).chain([
            0,
            47,
            48,
            49,
            SIGNATURE_LEN - 1,
            SIGNATURE_LEN - 56,
            SIGNATURE_LEN - 55,
        ]) {
            for bit in [0u8, 7] {
                let mut modified = case.signature.clone();
                modified[index] ^= 1 << bit;
                let accepted = assert_agree(
                    &case.public,
                    &case.key,
                    &case.message,
                    &modified,
                    &format!("seed {seed}, signature byte {index} bit {bit}"),
                );
                assert!(
                    !accepted,
                    "a modified signature verified: seed {seed}, byte {index}"
                );
            }
        }

        let mut other = case.message.clone();
        other.push(0);
        assert!(!assert_agree(
            &case.public,
            &case.key,
            &other,
            &case.signature,
            "a longer message"
        ));
        let mut other_key = case.public.clone();
        other_key[0] ^= 1;
        let other_key_parsed =
            PublicKey::from_jwk(&akp_jwk("ML-DSA-65", &other_key)).expect("any 1952 bytes");
        assert!(!assert_agree(
            &other_key,
            &other_key_parsed,
            &case.message,
            &case.signature,
            "another public key"
        ));
    }
}

proptest! {
    #![proptest_config(ProptestConfig { cases: 24, ..ProptestConfig::default() })]

    #[test]
    fn mldsa_backends_agree_on_random_modifications(
        seed in any::<u8>(),
        message in proptest::collection::vec(any::<u8>(), 0..300),
        edits in proptest::collection::vec((0..SIGNATURE_LEN, any::<u8>()), 1..4),
    ) {
        let case = fixture(seed, &message);
        let mut modified = case.signature.clone();
        for (index, value) in &edits {
            modified[*index] = *value;
        }
        let accepted = assert_agree(&case.public, &case.key, &case.message, &modified, "random edits");
        prop_assert_eq!(accepted, modified == case.signature);
    }

    #[test]
    fn mldsa_backends_agree_on_arbitrary_signatures_and_keys(
        public in proptest::collection::vec(any::<u8>(), 1952..=1952),
        message in proptest::collection::vec(any::<u8>(), 0..64),
        signature in proptest::collection::vec(any::<u8>(), SIGNATURE_LEN..=SIGNATURE_LEN),
    ) {
        let key = PublicKey::from_jwk(&akp_jwk("ML-DSA-65", &public)).expect("any 1952 bytes");
        prop_assert!(!assert_agree(&public, &key, &message, &signature, "random bytes"));
    }
}

fn ec_key() -> PublicKey {
    let x = "f83OJ3D2xF1Bg8vub9tLe1gHMzV76e8Tus9uPHvRVEU";
    let y = "x_FEzRu9m36HLN_tue659LNpXW6pCyStikYjKIWI5a0";
    PublicKey::from_jwk(&jwk(&format!(
        r#"{{"kty":"EC","alg":"ES256","crv":"P-256","x":"{x}","y":"{y}"}}"#
    )))
    .expect("a valid key")
}

proptest! {
    #![proptest_config(ProptestConfig { cases: 64, ..ProptestConfig::default() })]

    #[test]
    fn backends_never_panic_on_arbitrary_signatures(
        message in proptest::collection::vec(any::<u8>(), 0..200),
        signature in proptest::collection::vec(any::<u8>(), 0..4000),
        fixed in proptest::collection::vec(any::<u8>(), 64..=64),
    ) {
        let post_quantum = PublicKey::from_jwk(&akp_jwk("ML-DSA-65", &[9u8; 1952])).expect("any 1952 bytes");
        let classical = ec_key();
        for key in [&post_quantum, &classical] {
            let backends: [&dyn SignatureBackend; 2] = [&Es256, &MlDsa65];
            for backend in backends {
                for signature in [&signature, &fixed] {
                    prop_assert!(backend.verify(key, &message, signature).is_err());
                }
            }
        }
    }

    #[test]
    fn from_jwk_never_panics_on_arbitrary_members(
        x in "[A-Za-z0-9_=+/-]{0,60}",
        y in "[A-Za-z0-9_=+/-]{0,60}",
        public in "[A-Za-z0-9_=+/-]{0,3000}",
        alg in "[A-Za-z0-9-]{0,12}",
    ) {
        let ec = jwk(&format!(r#"{{"kty":"EC","alg":"ES256","crv":"P-256","x":"{x}","y":"{y}"}}"#));
        let akp = jwk(&format!(r#"{{"kty":"AKP","alg":"{alg}","pub":"{public}"}}"#));
        let _ = PublicKey::from_jwk(&ec);
        let _ = PublicKey::from_jwk(&akp);
    }
}
