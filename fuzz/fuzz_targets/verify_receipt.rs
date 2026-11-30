#![no_main]

use glemo_formats::envelope::Envelope;
use glemo_formats::json;
use glemo_fuzz::{RECEIPT_NOW, presentation_options, receipt_bundle};
use glemo_verify_core::{CheckStatus, Inputs, Report, Result3, VerifyOptions, verify_receipt};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let bundle = receipt_bundle();
    let inputs = Inputs::new(bundle);
    let envelope = Envelope::parse(data).is_ok();

    let operational = VerifyOptions::new(RECEIPT_NOW);
    let mut historical = VerifyOptions::new(RECEIPT_NOW);
    historical.historical = true;
    let mut demanding = VerifyOptions::new(RECEIPT_NOW);
    demanding.strict_revocation = true;
    demanding.require_inclusion = true;
    demanding.require_status = true;
    demanding.require_witnessed = true;
    demanding.i_am_audience = true;
    let presentation = presentation_options();

    for options in [&operational, &historical, &demanding, &presentation] {
        let report = verify_receipt(data, &inputs, options);
        check(&report, envelope);
        assert_eq!(report, verify_receipt(data, &inputs, options));
    }
});

fn check(report: &Report, envelope: bool) {
    let failed = report
        .checks
        .iter()
        .any(|check| check.status == CheckStatus::Fail);
    let unsupported = report
        .checks
        .iter()
        .any(|check| check.status == CheckStatus::Unsupported);
    match report.result {
        Result3::Valid => {
            assert!(envelope, "a receipt that is not an envelope is never valid");
            assert!(!failed && !unsupported);
            assert_eq!(report.exit_code(), 0);
        }
        Result3::Invalid => {
            assert!(failed);
            assert!(matches!(report.exit_code(), 1 | 4));
            assert!(report.code().is_some());
        }
        Result3::Indeterminate => {
            assert!(!failed);
            assert_eq!(report.exit_code(), 2);
        }
        other => panic!("a result the fuzz target does not know: {other:?}"),
    }
    let text = report.to_json();
    assert!(json::parse(text.as_bytes()).is_ok(), "{text}");
}
