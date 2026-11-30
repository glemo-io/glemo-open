//! Fixed inputs shared by the fuzz targets: a trust bundle and a clock that make the valid receipts of `vectors` verify.

use glemo_formats::base64url;
use glemo_verify_core::trust::TrustBundle;
use std::sync::OnceLock;

const RECEIPT_TRUST: &[u8] = include_bytes!("../../vectors/TV-R/R-001/input/trust.json");
const RECEIPT_PIN: &str = include_str!("../../vectors/TV-R/R-001/input/pin");
const CHAIN_TRUST: &[u8] = include_bytes!("../../vectors/TV-K/K-001/input/current.json");
const CHAIN_PIN: &str = include_str!("../../vectors/TV-K/K-001/input/pin");

/// The time at which the receipts of `vectors/TV-R` are verified, the `now` of R-001.
pub const RECEIPT_NOW: u64 = 1_793_534_520;

fn anchored(bytes: &[u8], pin: &str) -> TrustBundle {
    let pin: [u8; 32] = base64url::decode(pin.trim())
        .expect("the pin is base64url")
        .try_into()
        .expect("the pin is 32 bytes");
    TrustBundle::from_anchor(bytes, &pin).expect("the fixed bundle is accepted")
}

/// The trust bundle of R-001, anchored against its published pin.
pub fn receipt_bundle() -> &'static TrustBundle {
    static BUNDLE: OnceLock<TrustBundle> = OnceLock::new();
    BUNDLE.get_or_init(|| anchored(RECEIPT_TRUST, RECEIPT_PIN))
}

/// The bundle that K-001 holds, anchored against its published pin, which candidates are chained from.
pub fn held_bundle() -> &'static TrustBundle {
    static BUNDLE: OnceLock<TrustBundle> = OnceLock::new();
    BUNDLE.get_or_init(|| anchored(CHAIN_TRUST, CHAIN_PIN))
}

#[cfg(test)]
mod tests;
