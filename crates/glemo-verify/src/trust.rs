//! The `trust show` and `trust update` commands and the acceptance of the trust bundle that every command shares.

use crate::cli::{Pin, ShowArgs, UpdateArgs};
use crate::input;
use crate::output::{self, Failure};
use core::fmt::Write as _;
use glemo_formats::base64url;
use glemo_formats::trust_bundle::{BundleClaims, BundleEnvelope};
use glemo_verify_core::trust::{TrustBundle, TrustError};
use sha2::{Digest, Sha256};

const NO_PIN: &str = "no pin for the trust bundle: pass --trust-pin <sha256>, the unpadded base64url SHA-256 of the \
                      payload of the bundle. A release of the verifier embeds a pinned bundle only once production \
                      keys exist, so until then the bundle is accepted only against a pin that comes from a source \
                      you already trust";

/// The pin of a bundle: its unpadded base64url form, 43 characters, is what `trust show` prints.
pub(crate) fn parse_pin(text: &str) -> Result<Pin, String> {
    base64url::decode(text)
        .ok()
        .and_then(|bytes| <[u8; 32]>::try_from(bytes).ok())
        .map(Pin)
        .ok_or_else(|| {
            "expected the unpadded base64url SHA-256 of the bundle payload (43 characters)"
                .to_owned()
        })
}

pub(crate) fn require_pin(pin: Option<Pin>) -> Result<Pin, Failure> {
    pin.ok_or_else(|| Failure::trust(NO_PIN))
}

pub(crate) fn trust_failure(error: &TrustError) -> Failure {
    Failure::trust(format!("trust bundle not accepted: {error}"))
}

/// Accepts the first bundle against `pin` (profile section 3.3.2).
pub(crate) fn anchor(bytes: &[u8], pin: Pin) -> Result<TrustBundle, Failure> {
    TrustBundle::from_anchor(bytes, &pin.0).map_err(|error| trust_failure(&error))
}

/// Accepts `candidate` as the successor of `current`, which is anchored against `pin`.
pub(crate) fn update(
    current: &[u8],
    pin: &[u8; 32],
    candidate: &[u8],
    now: u64,
    historical: bool,
) -> Result<TrustBundle, TrustError> {
    let held = TrustBundle::from_anchor(current, pin)?;
    TrustBundle::verify_chain(candidate, Some(&held), now, historical)
}

pub(crate) fn run_update(args: &UpdateArgs) -> Result<u8, Failure> {
    let pin = require_pin(args.trust_pin)?;
    let candidate = input::read_json(&args.candidate, "candidate trust bundle")?;
    let current = input::read_json(&args.against, "current trust bundle")?;
    let now = input::now(args.now)?;
    let bundle = update(&current, &pin.0, &candidate, now, args.historical)
        .map_err(|error| trust_failure(&error))?;
    let mut out = String::from("accepted\n");
    let _ = writeln!(out, "version: {}", bundle.version());
    let _ = writeln!(out, "pin: {}", base64url::encode(&bundle.payload_hash()));
    for warning in bundle.warnings() {
        let _ = writeln!(out, "warning: {warning}");
    }
    output::print(out.as_bytes())?;
    Ok(0)
}

pub(crate) fn run_show(args: &ShowArgs) -> Result<u8, Failure> {
    let bytes = input::read_json(&args.bundle, "trust bundle")?;
    let anchored = match args.trust_pin {
        Some(pin) => {
            anchor(&bytes, pin)?;
            true
        }
        None => false,
    };
    let envelope = BundleEnvelope::parse(&bytes).map_err(|error| trust_failure(&error))?;
    let claims = BundleClaims::parse(envelope.payload()).map_err(|error| trust_failure(&error))?;
    let pin: [u8; 32] = Sha256::digest(envelope.payload()).into();

    let mut out = String::new();
    let _ = writeln!(
        out,
        "profile: glemo-trust-bundle/1.{}",
        claims.profile_minor
    );
    let _ = writeln!(out, "version: {}", claims.version);
    let _ = writeln!(out, "iat: {}", claims.iat);
    let _ = writeln!(out, "exp: {}", claims.exp);
    let _ = writeln!(out, "pin: {}", base64url::encode(&pin));
    let _ = writeln!(out, "anchored: {}", if anchored { "yes" } else { "no" });
    for signature in envelope.signatures() {
        let _ = writeln!(out, "signature: {} {}", signature.alg(), signature.kid());
    }
    for key in &claims.root_keys {
        let _ = writeln!(out, "root_key: {} {}", key.alg, key.kid);
    }
    for issuer in &claims.issuers {
        let _ = writeln!(out, "issuer: {} ({} keys)", issuer.iss, issuer.keys.len());
    }
    for log in &claims.logs {
        let _ = writeln!(out, "log: {} ({} keys)", log.log_id, log.keys.len());
    }
    let _ = writeln!(
        out,
        "witnesses: {} (threshold {} of {})",
        claims.witnesses.len(),
        claims.witness_policy.threshold,
        claims.witness_policy.of.len()
    );
    let _ = writeln!(out, "attestors: {}", claims.attestors.len());
    let _ = writeln!(
        out,
        "status_list_issuers: {}",
        claims.status_list_issuers.len()
    );
    let _ = writeln!(out, "verifier_releases: {}", claims.verifier_releases.len());
    let _ = writeln!(out, "deciders: {}", claims.deciders.len());
    let _ = writeln!(out, "cosigners: {}", claims.cosigners.len());
    if !anchored {
        out.push_str("note: the signatures are not verified without --trust-pin\n");
    }
    output::print(out.as_bytes())?;
    Ok(0)
}
