//! The `receipt` command: reads the files named on the command line and hands them to the verification core.

use crate::cli::{Format, ReceiptArgs};
use crate::input;
use crate::output::{self, Failure, INVALID};
use crate::trust;
use glemo_formats::json::{self, Value};
use glemo_verify_core::trust::TrustBundle;
use glemo_verify_core::{Disclosure, Inputs, Report, SmtProof, VerifyOptions, verify_receipt};
use std::io::{self, Write};
use std::path::Path;

/// The inputs of a verification besides the receipt and the trust bundle, as read from their files.
#[derive(Default)]
pub(crate) struct Extras {
    pub(crate) disclosures: Option<Vec<Disclosure>>,
    pub(crate) kb_jwt: Option<String>,
    pub(crate) status_list: Option<Vec<u8>>,
    pub(crate) checkpoint: Option<Vec<u8>>,
    pub(crate) inclusion: Option<Vec<u8>>,
    pub(crate) attestations: Vec<Vec<u8>>,
    pub(crate) policy: Option<Vec<u8>>,
    pub(crate) nullifier_proofs: Vec<SmtProof>,
    pub(crate) prev: Option<Vec<u8>>,
}

impl Extras {
    fn load(args: &ReceiptArgs) -> Result<Self, Failure> {
        let optional = |path: &Option<std::path::PathBuf>, what: &str| {
            path.as_deref()
                .map(|path| input::read(path, what))
                .transpose()
        };
        let disclosures = args
            .disclosures
            .as_deref()
            .map(|path| {
                disclosures(&input::read(path, "disclosures")?)
                    .map_err(|reason| unreadable(path, "disclosures", &reason))
            })
            .transpose()?;
        let kb_jwt = args
            .kb_jwt
            .as_deref()
            .map(|path| input::read_text(path, "key-binding JWT"))
            .transpose()?;
        let attestations = args
            .attestation
            .iter()
            .map(|path| input::read(path, "attestation"))
            .collect::<Result<_, _>>()?;
        let nullifier_proofs = args
            .nullifier_proof
            .iter()
            .map(|path| input::read(path, "nullifier proof").map(SmtProof::new))
            .collect::<Result<_, _>>()?;
        if let Some(engine) = &args.engine {
            input::read(engine, "policy engine")?;
        }
        Ok(Self {
            disclosures,
            kb_jwt,
            status_list: optional(&args.status_list, "status list token")?,
            checkpoint: optional(&args.checkpoint, "checkpoint")?,
            inclusion: optional(&args.inclusion, "inclusion receipt")?,
            attestations,
            policy: optional(&args.policy, "policy document")?,
            nullifier_proofs,
            prev: optional(&args.prev, "previous receipt")?,
        })
    }
}

fn unreadable(path: &Path, what: &str, reason: &str) -> Failure {
    Failure::input(format!("cannot read {what} {}: {reason}", path.display()))
}

/// The disclosures of a file: a JSON array of base64url strings or a receipt whose first signature carries them in
/// `header.disclosures` (profile section 6.5).
fn disclosures(bytes: &[u8]) -> Result<Vec<Disclosure>, String> {
    let value =
        json::parse(bytes).map_err(|error| format!("not JSON: {} ({error})", error.code()))?;
    let list = match &value {
        Value::Array(_) => Some(&value),
        Value::Object(members) => {
            let Some(Value::Array(signatures)) = members.get("signatures") else {
                return Err("neither a list of disclosures nor a receipt".to_owned());
            };
            let Some(Value::Object(first)) = signatures.first() else {
                return Err("neither a list of disclosures nor a receipt".to_owned());
            };
            match first.get("header") {
                Some(Value::Object(header)) => header.get("disclosures"),
                None => None,
                Some(_) => {
                    return Err("the header of the first signature is not an object".to_owned());
                }
            }
        }
        _ => return Err("neither a list of disclosures nor a receipt".to_owned()),
    };
    let Some(list) = list else {
        return Ok(Vec::new());
    };
    let Value::Array(items) = list else {
        return Err("the disclosures are not a list".to_owned());
    };
    items
        .iter()
        .map(|item| match item {
            Value::String(text) => Ok(Disclosure::new(text.clone())),
            _ => Err("a disclosure is not a string".to_owned()),
        })
        .collect()
}

/// Verifies `receipt` with every input that was given; the same call serves the command and the vectors.
pub(crate) fn verify(
    receipt: &[u8],
    bundle: &TrustBundle,
    extras: &Extras,
    options: &VerifyOptions,
) -> Report {
    let attestations: Vec<&[u8]> = extras.attestations.iter().map(Vec::as_slice).collect();
    let mut inputs = Inputs::new(bundle);
    inputs.disclosures = extras.disclosures.as_deref();
    inputs.kb_jwt = extras.kb_jwt.as_deref();
    inputs.status_list_token = extras.status_list.as_deref();
    inputs.checkpoint = extras.checkpoint.as_deref();
    inputs.inclusion_receipt = extras.inclusion.as_deref();
    inputs.attestations = &attestations;
    inputs.policy_document = extras.policy.as_deref();
    inputs.nullifier_proofs = &extras.nullifier_proofs;
    inputs.prev_receipt = extras.prev.as_deref();
    verify_receipt(receipt, &inputs, options)
}

pub(crate) fn run(args: &ReceiptArgs) -> Result<u8, Failure> {
    if args.online {
        return Err(Failure::usage(
            "--online is not available in this version: glemo-verify only runs offline",
        ));
    }
    let pin = trust::require_pin(args.trust_pin)?;
    let now = input::now(args.now)?;
    let receipt = input::read_json(&args.receipt, "receipt")?;
    let bundle_bytes = input::read_json(&args.trust, "trust bundle")?;
    let extras = Extras::load(args)?;
    let bundle = trust::anchor(&bundle_bytes, pin)?;

    let mut options = VerifyOptions::new(now);
    options.max_skew = args.skew;
    options.historical = args.historical;
    options.strict_revocation = args.strict_revocation;
    options.i_am_audience = args.i_am_audience;
    options.require_inclusion = args.require_inclusion;
    options.require_witnessed = args.require_witnessed;
    options.require_status = args.require_status;
    options.expected_aud.clone_from(&args.aud);
    options.expected_nonce.clone_from(&args.nonce);

    if args.reexecute && !args.quiet {
        let _ = writeln!(
            io::stderr(),
            "glemo-verify: --reexecute: re-execution of the policy is not available in this version, \
             so the policy document is reported as unsupported"
        );
    }
    let report = verify(&receipt, &bundle, &extras, &options);
    if !args.quiet {
        match args.format {
            Format::Json => output::print(report.to_json().as_bytes())?,
            Format::Text => output::print(output::text(&report).as_bytes())?,
        }
    }
    let code = report.exit_code();
    Ok(
        if code == 0 && args.warnings_as_errors && !report.warnings().is_empty() {
            INVALID
        } else {
            code
        },
    )
}
