//! Deterministic offline verification core for Glemo decision receipts.
//!
//! [`verify_receipt`] runs the algorithm of profile section 3.2 and returns a [`Report`], which [`Report::to_json`]
//! serializes with a fixed key order. [`sig`] holds the signature backends of section 3.1.2 (`ES256` and `ML-DSA-65`) and
//! the JWK handling that resolves the key of a signature (section 3.2, steps 5 and 6). [`trust`] holds the trust bundle
//! that those keys come from (section 3.3.2): how the first bundle is accepted against a pin and how each later one
//! chains from the one held. [`key_binding`] holds the digest and the time rules of the key-binding JWT of a
//! presentation (section 3.4). [`verify_status_list_token`] checks a status list token and reads the state of a receipt
//! in it (sections 3.7 and 5.5), as of the date of the list.

#![no_std]
#![forbid(unsafe_code)]

extern crate alloc;
#[cfg(feature = "std")]
extern crate std;

mod disclosure;
pub mod key_binding;
mod options;
mod receipt;
mod report;
pub mod sig;
mod status;
pub mod trust;

pub use options::{AgentIdentity, Disclosure, Inputs, SmtProof, VerifyOptions};
pub use receipt::verify_receipt;
pub use report::{
    AssertedBy, Check, CheckStatus, Report, Result3, StatusInfo, StatusState, TransparencyInfo,
};
pub use status::verify_status_list_token;

/// Entry points that only exist in builds made by `cargo fuzz`, which sets `--cfg fuzzing`, so that the fuzz targets
/// reach code that has no public entry point of its own. They are not part of the API.
#[cfg(fuzzing)]
#[doc(hidden)]
pub mod fuzzing {
    use glemo_formats::Code;
    use glemo_formats::json::Value;

    /// Step 8 on a payload and the texts of its disclosures: the claims with the disclosures applied and whether a salt
    /// was short, or the code of the rejection.
    ///
    /// # Errors
    ///
    /// The code of the rejection.
    pub fn apply_disclosures(
        root: &Value,
        texts: &[&str],
        max_skew: u64,
    ) -> Result<(Value, bool), Code> {
        crate::disclosure::apply(root, texts, max_skew)
            .map(|applied| (applied.claims, applied.short_salt))
            .map_err(|rejection| rejection.code)
    }
}

/// Version of the verification core, as declared in its package manifest.
pub const VERSION: &str = env!("CARGO_PKG_VERSION");
