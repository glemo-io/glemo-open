//! Strict parsers and canonical encodings for Glemo decision receipts.
//!
//! The serialization conventions of profile section 1.6 live here: base64url without padding, JSON restricted to
//! integers below 2^53 with unique keys, and the RFC 8785 canonical form. On top of them sit the JWS General envelope
//! and protected header checks of verification steps 1 and 2 of section 3.2, the claims model and schema checks of step
//! 3, the Key Binding JWT of section 3.4, the status list token of section 5.5, the trust bundle of section 3.3.2, and
//! the registry of error and warning codes of Appendix A.7.

#![no_std]
#![forbid(unsafe_code)]

extern crate alloc;
#[cfg(feature = "std")]
extern crate std;

pub mod base64url;
pub mod claims;
pub mod envelope;
mod error;
pub mod header;
pub mod jcs;
pub mod json;
#[cfg(kani)]
mod kani;
pub mod kb_jwt;
pub mod status_list;
pub mod trust_bundle;

pub use error::{Code, FormatError};
