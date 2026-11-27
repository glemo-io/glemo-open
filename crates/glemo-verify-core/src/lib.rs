//! Deterministic offline verification core for Glemo decision receipts.

#![no_std]
#![forbid(unsafe_code)]

extern crate alloc;
#[cfg(feature = "std")]
extern crate std;

/// Version of the verification core, as declared in its package manifest.
pub const VERSION: &str = env!("CARGO_PKG_VERSION");
