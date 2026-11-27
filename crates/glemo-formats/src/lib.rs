//! Strict parsers and canonical encodings for Glemo decision receipts.
//!
//! The serialization conventions of profile section 1.6 live here: base64url without padding, JSON restricted to
//! integers below 2^53 with unique keys, and the RFC 8785 canonical form.

#![no_std]
#![forbid(unsafe_code)]

extern crate alloc;
#[cfg(feature = "std")]
extern crate std;

pub mod base64url;
mod error;
pub mod jcs;
pub mod json;

pub use error::FormatError;
