//! The `status` command: checks a status list token on its own and, when an index is given, reads that entry.

use crate::cli::StatusArgs;
use crate::input;
use crate::output::{self, Failure};
use crate::trust;
use glemo_verify_core::{VerifyOptions, verify_status_list_token};

pub(crate) fn run(args: &StatusArgs) -> Result<u8, Failure> {
    let pin = trust::require_pin(args.trust_pin)?;
    let now = input::now(args.now)?;
    let token = input::read(&args.list, "status list token")?;
    let bundle_bytes = input::read_json(&args.trust, "trust bundle")?;
    let bundle = trust::anchor(&bundle_bytes, pin)?;

    let mut options = VerifyOptions::new(now);
    options.max_skew = args.skew;
    options.historical = args.historical;
    options.status_max_age = args.status_max_age;
    options.accept_suspended = args.accept_suspended;

    let report = verify_status_list_token(&token, &bundle, args.idx, &options);
    output::finish(
        &report,
        args.format,
        args.quiet,
        args.warnings_as_errors,
        output::status_text,
    )
}
