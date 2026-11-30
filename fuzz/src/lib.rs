//! Fixed inputs shared by the fuzz targets: a trust bundle and a clock that make the valid receipts of `vectors` verify.

use glemo_formats::base64url;
use glemo_formats::json::{self, Value};
use glemo_verify_core::VerifyOptions;
use glemo_verify_core::trust::TrustBundle;
use std::sync::OnceLock;

const RECEIPT_TRUST: &[u8] = include_bytes!("../../vectors/TV-R/R-001/input/trust.json");
const RECEIPT_PIN: &str = include_str!("../../vectors/TV-R/R-001/input/pin");
const CHAIN_TRUST: &[u8] = include_bytes!("../../vectors/TV-K/K-001/input/current.json");
const CHAIN_PIN: &str = include_str!("../../vectors/TV-K/K-001/input/pin");
const PRESENTATION_OPTIONS: &[u8] = include_bytes!("../../vectors/TV-P/P-007/input/options.json");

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

/// The options under which P-007, a presentation that verifies, passes step 9: the audience and the nonce that the
/// vector expects, read from its `options.json`, at the clock of the receipts, with `i_am_audience` off so that no
/// token is excused.
///
/// # Panics
///
/// If `options.json` of P-007 has no string `expected_aud` or `expected_nonce`.
pub fn presentation_options() -> VerifyOptions {
    static EXPECTED: OnceLock<(String, String)> = OnceLock::new();
    let (aud, nonce) = EXPECTED.get_or_init(|| {
        let Ok(Value::Object(members)) = json::parse(PRESENTATION_OPTIONS) else {
            panic!("the options of P-007 are a JSON object");
        };
        let text = |name: &str| match members.get(name) {
            Some(Value::String(text)) => text.clone(),
            _ => panic!("the options of P-007 have a string {name}"),
        };
        (text("expected_aud"), text("expected_nonce"))
    });
    let mut options = VerifyOptions::new(RECEIPT_NOW);
    options.expected_aud = Some(aud.clone());
    options.expected_nonce = Some(nonce.clone());
    options
}

/// The four option sets that the `verify_receipt` target runs every input under: operational, historical, demanding
/// (every requirement on, `i_am_audience` set) and [`presentation_options`].
pub fn option_sets() -> [VerifyOptions; 4] {
    let operational = VerifyOptions::new(RECEIPT_NOW);
    let mut historical = VerifyOptions::new(RECEIPT_NOW);
    historical.historical = true;
    let mut demanding = VerifyOptions::new(RECEIPT_NOW);
    demanding.strict_revocation = true;
    demanding.require_inclusion = true;
    demanding.require_status = true;
    demanding.require_witnessed = true;
    demanding.i_am_audience = true;
    [operational, historical, demanding, presentation_options()]
}

#[cfg(test)]
mod tests;
