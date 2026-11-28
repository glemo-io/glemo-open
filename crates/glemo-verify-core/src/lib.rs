//! Deterministic offline verification core for Glemo decision receipts.
//!
//! [`sig`] holds the signature backends of profile section 3.1.2 (`ES256` and `ML-DSA-65`) and the JWK handling that
//! resolves the key of a signature (section 3.2, steps 5 and 6).

#![no_std]
#![forbid(unsafe_code)]

extern crate alloc;
#[cfg(feature = "std")]
extern crate std;

pub mod sig;

/// Version of the verification core, as declared in its package manifest.
pub const VERSION: &str = env!("CARGO_PKG_VERSION");
