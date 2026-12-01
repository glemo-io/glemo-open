//! The command line: arguments, their checks and the dispatch to the commands.

use crate::output::{self, Failure, USAGE};
use crate::{receipt, status, trust, vectors};
use clap::{Args, Parser, Subcommand};
use glemo_formats::{jcs, json};
use std::ffi::OsString;
use std::path::PathBuf;

const EXIT_CODES: &str = "\
Exit codes:
  0   valid
  1   invalid (also: a conformance vector differs from its frozen output)
  2   indeterminate
  3   input error: a file cannot be read, is larger than 16 MiB or is not well-formed JSON
  4   trust error: the trust bundle is not pinned, not accepted or expired
  64  usage error";

const STATUS_EXIT_CODES: &str = "\
Exit codes:
  0   valid
  1   invalid (also: a file that is not a status list token, E_STATUS_TOKEN)
  2   indeterminate
  3   input error: a file cannot be read or is larger than 16 MiB, or a trust bundle that is not well-formed JSON
  4   trust error: the trust bundle is not pinned, not accepted or expired
  64  usage error";

/// The SHA-256 of the payload of a trust bundle, which anchors it.
#[derive(Clone, Copy, Debug)]
pub(crate) struct Pin(pub(crate) [u8; 32]);

#[derive(Clone, Copy, Debug)]
pub(crate) enum Format {
    Json,
    Text,
}

fn parse_format(text: &str) -> Result<Format, String> {
    match text {
        "json" => Ok(Format::Json),
        "text" => Ok(Format::Text),
        "sarif" => Err("the sarif format is not available in this version".to_owned()),
        _ => Err("expected json or text".to_owned()),
    }
}

/// Verifies Glemo decision receipts offline.
#[derive(Debug, Parser)]
#[command(name = "glemo-verify", version, arg_required_else_help = true, after_help = EXIT_CODES)]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Debug, Subcommand)]
enum Command {
    /// Verify a receipt against a trust bundle
    Receipt(Box<ReceiptArgs>),
    /// Check a status list token and read the state of one entry in it, as of the date of the list
    #[command(after_help = STATUS_EXIT_CODES)]
    Status(Box<StatusArgs>),
    /// Print the RFC 8785 canonical form of a JSON file
    Jcs(JcsArgs),
    /// Show or update a trust bundle
    Trust(TrustArgs),
    /// Run the conformance vectors
    Vectors(VectorsArgs),
}

/// Arguments of `glemo-verify receipt`.
#[derive(Debug, Args)]
#[allow(clippy::struct_excessive_bools)]
pub(crate) struct ReceiptArgs {
    /// The receipt, a JSON file: one that is not well-formed JSON is an input error (exit 3), and well-formed JSON that
    /// breaks the receipt rules is an invalid receipt (exit 1)
    pub(crate) receipt: PathBuf,
    /// The trust bundle, a JSON file: not well-formed JSON is an input error (exit 3), JSON that is not accepted as a
    /// bundle is a trust error (exit 4)
    #[arg(long, value_name = "BUNDLE")]
    pub(crate) trust: PathBuf,
    /// The unpadded base64url SHA-256 of the payload of the trust bundle; without it the bundle is not accepted
    #[arg(long, value_name = "SHA256", value_parser = trust::parse_pin)]
    pub(crate) trust_pin: Option<Pin>,
    /// The time of the verification in Unix seconds; the system clock when absent
    #[arg(long, value_name = "UNIX")]
    pub(crate) now: Option<u64>,
    /// The clock skew in seconds that the time checks tolerate
    #[arg(long, value_name = "SECONDS", default_value_t = 300)]
    pub(crate) skew: u32,
    /// Historical mode: an expired receipt, bundle or status list is a warning
    #[arg(long)]
    pub(crate) historical: bool,
    /// Treat a key revoked after iat as fatal
    #[arg(long)]
    pub(crate) strict_revocation: bool,
    /// Require an inclusion receipt, or the result is indeterminate
    #[arg(long)]
    pub(crate) require_inclusion: bool,
    /// Require a witnessed checkpoint, or the result is indeterminate
    #[arg(long)]
    pub(crate) require_witnessed: bool,
    /// Require a status list that gives the state of the receipt, or the result is indeterminate
    #[arg(long)]
    pub(crate) require_status: bool,
    /// Accept a receipt whose entry in the status list is SUSPENDED, with the warning W_STATUS_SUSPENDED; an entry that is
    /// INVALID or CONSUMED still fails; needs --status-list
    #[arg(long, requires = "status_list")]
    pub(crate) accept_suspended: bool,
    /// The age in seconds beyond which a status list is stale, in place of its own ttl; a stale list is still read, with
    /// the warning W_STATUS_STALE; needs --status-list
    #[arg(long, value_name = "SECONDS", requires = "status_list")]
    pub(crate) status_max_age: Option<u64>,
    /// The verifier is the audience of the receipt, which excuses a missing key-binding JWT; one that is given is
    /// verified all the same
    #[arg(long)]
    pub(crate) i_am_audience: bool,
    /// Print no report; the exit code is the only output
    #[arg(long)]
    pub(crate) quiet: bool,
    /// Exit 1 instead of 0 when a valid result carries any warning (a W_ code); other exit codes are unchanged. In this
    /// version every valid result carries W_INCLUSION_UNKNOWN, because log inclusion is not verified yet, and one
    /// without a status list also carries W_STATUS_UNKNOWN, so with this flag a valid receipt exits 1
    #[arg(long)]
    pub(crate) warnings_as_errors: bool,
    /// The previous receipt that the receipt names in `prev`
    #[arg(long, value_name = "FILE")]
    pub(crate) prev: Option<PathBuf>,
    /// The disclosures: a JSON array of base64url strings, or a receipt that carries them. A receipt is read as the
    /// verifier reads one, and when steps 1 or 2 refuse it the file is an input error (exit 3) whose message names the
    /// code that the same object would get as a receipt, such as E_PARSE or E_TYP
    #[arg(long, value_name = "FILE")]
    pub(crate) disclosures: Option<PathBuf>,
    /// The key-binding JWT of a presentation, as text: step 9 verifies it with the holder key of the receipt's `cnf`
    /// and needs --aud and --nonce; a receipt may carry it in `signatures[0].header.kb_jwt` instead, and when both are
    /// given they must be the same text (whitespace around the token in the file is ignored). A `kb_jwt` anywhere else
    /// in the receipt (at the top level, directly in a signature entry or in the header of a later signature) is
    /// E_KB_JWT, and only one inside a protected header is ignored
    #[arg(long, value_name = "FILE", requires_all = ["aud", "nonce"])]
    pub(crate) kb_jwt: Option<PathBuf>,
    /// The audience the key-binding JWT must name, whether it is given with --kb-jwt or carried in the header of the
    /// receipt; needs --nonce
    #[arg(long, value_name = "AUD", requires = "nonce")]
    pub(crate) aud: Option<String>,
    /// The nonce the key-binding JWT must carry, whether it is given with --kb-jwt or carried in the header of the
    /// receipt; needs --aud
    #[arg(long, value_name = "NONCE", requires = "aud")]
    pub(crate) nonce: Option<String>,
    /// A status list token that covers the receipt, in the JWS General form of the profile or as the compact JWT of the
    /// standard: step 10 verifies it and reads the state of the receipt as of the date of the list
    #[arg(long, value_name = "FILE")]
    pub(crate) status_list: Option<PathBuf>,
    /// A checkpoint of the log (not verified in this version)
    #[arg(long, value_name = "FILE")]
    pub(crate) checkpoint: Option<PathBuf>,
    /// An inclusion receipt (not verified in this version)
    #[arg(long, value_name = "FILE")]
    pub(crate) inclusion: Option<PathBuf>,
    /// An attestation; may be repeated (not verified in this version)
    #[arg(long, value_name = "FILE")]
    pub(crate) attestation: Vec<PathBuf>,
    /// The policy document (not verified in this version)
    #[arg(long, value_name = "FILE")]
    pub(crate) policy: Option<PathBuf>,
    /// The policy engine to re-execute the policy with; needs --policy and --reexecute
    #[arg(long, value_name = "FILE", requires_all = ["reexecute", "policy"])]
    pub(crate) engine: Option<PathBuf>,
    /// Re-execute the policy with --engine (not available in this version)
    #[arg(long, requires_all = ["engine", "policy"])]
    pub(crate) reexecute: bool,
    /// A nullifier proof; may be repeated (not verified in this version)
    #[arg(long, value_name = "FILE")]
    pub(crate) nullifier_proof: Vec<PathBuf>,
    /// Fetch what is missing from the network (not available in this version: the program is offline)
    #[arg(long)]
    pub(crate) online: bool,
    /// The output format: json is the report, text is one line per check and the result
    #[arg(long, value_name = "json|text", default_value = "json", value_parser = parse_format)]
    pub(crate) format: Format,
}

/// Arguments of `glemo-verify status`.
#[derive(Debug, Args)]
#[allow(clippy::struct_excessive_bools)]
pub(crate) struct StatusArgs {
    /// The status list token, in the JWS General form of the profile or as the compact JWT of the standard: a file that
    /// cannot be read is an input error (exit 3), and one that is not a valid token is E_STATUS_TOKEN (exit 1)
    pub(crate) list: PathBuf,
    /// The index of the entry to read, whose state is reported as of the date of the list; without it only the token is
    /// checked and no entry is read
    #[arg(long, value_name = "INDEX")]
    pub(crate) idx: Option<u64>,
    /// The trust bundle, a JSON file: not well-formed JSON is an input error (exit 3), JSON that is not accepted as a
    /// bundle is a trust error (exit 4)
    #[arg(long, value_name = "BUNDLE")]
    pub(crate) trust: PathBuf,
    /// The unpadded base64url SHA-256 of the payload of the trust bundle; without it the bundle is not accepted
    #[arg(long, value_name = "SHA256", value_parser = trust::parse_pin)]
    pub(crate) trust_pin: Option<Pin>,
    /// The time of the verification in Unix seconds; the system clock when absent
    #[arg(long, value_name = "UNIX")]
    pub(crate) now: Option<u64>,
    /// The clock skew in seconds that the time checks tolerate
    #[arg(long, value_name = "SECONDS", default_value_t = 300)]
    pub(crate) skew: u32,
    /// Historical mode: an expired trust bundle or status list is used, with a warning
    #[arg(long)]
    pub(crate) historical: bool,
    /// The age in seconds beyond which the list is stale, in place of its own ttl; a stale list is still read, with the
    /// warning W_STATUS_STALE
    #[arg(long, value_name = "SECONDS")]
    pub(crate) status_max_age: Option<u64>,
    /// Accept an entry that reads SUSPENDED, with the warning W_STATUS_SUSPENDED; needs --idx
    #[arg(long, requires = "idx")]
    pub(crate) accept_suspended: bool,
    /// Print no report; the exit code is the only output
    #[arg(long)]
    pub(crate) quiet: bool,
    /// Exit 1 instead of 0 when a valid result carries any warning (a W_ code); other exit codes are unchanged
    #[arg(long)]
    pub(crate) warnings_as_errors: bool,
    /// The output format: json is the report, text is one line per check, the state with the date it is as of, and the
    /// result
    #[arg(long, value_name = "json|text", default_value = "json", value_parser = parse_format)]
    pub(crate) format: Format,
}

/// Arguments of `glemo-verify jcs`.
#[derive(Debug, Args)]
struct JcsArgs {
    /// The JSON file
    file: PathBuf,
}

/// Arguments of `glemo-verify trust`.
#[derive(Debug, Args)]
struct TrustArgs {
    #[command(subcommand)]
    command: TrustCommand,
}

#[derive(Debug, Subcommand)]
enum TrustCommand {
    /// Print the content of a trust bundle
    Show(ShowArgs),
    /// Accept a candidate trust bundle against the one held
    Update(UpdateArgs),
}

/// Arguments of `glemo-verify trust show`.
#[derive(Debug, Args)]
pub(crate) struct ShowArgs {
    /// The trust bundle, a JSON file
    pub(crate) bundle: PathBuf,
    /// The unpadded base64url SHA-256 of the payload of the bundle; with it the bundle is accepted before it is shown
    #[arg(long, value_name = "SHA256", value_parser = trust::parse_pin)]
    pub(crate) trust_pin: Option<Pin>,
}

/// Arguments of `glemo-verify trust update`.
#[derive(Debug, Args)]
pub(crate) struct UpdateArgs {
    /// The candidate trust bundle, a JSON file
    pub(crate) candidate: PathBuf,
    /// The trust bundle held, which must sign the candidate
    #[arg(long, value_name = "CURRENT")]
    pub(crate) against: PathBuf,
    /// The unpadded base64url SHA-256 of the payload of the bundle held; without it nothing is accepted
    #[arg(long, value_name = "SHA256", value_parser = trust::parse_pin)]
    pub(crate) trust_pin: Option<Pin>,
    /// The time of the update in Unix seconds; the system clock when absent
    #[arg(long, value_name = "UNIX")]
    pub(crate) now: Option<u64>,
    /// Historical mode: an expired candidate is accepted with a warning
    #[arg(long)]
    pub(crate) historical: bool,
}

/// Arguments of `glemo-verify vectors`.
#[derive(Debug, Args)]
struct VectorsArgs {
    #[command(subcommand)]
    command: VectorsCommand,
}

#[derive(Debug, Subcommand)]
enum VectorsCommand {
    /// Run the conformance vectors and fail if any differs
    Run(RunArgs),
}

/// Arguments of `glemo-verify vectors run`.
#[derive(Debug, Args)]
pub(crate) struct RunArgs {
    /// Run only the vectors whose name matches this pattern, in which * stands for any text and ? for one character
    #[arg(long, value_name = "PATTERN")]
    pub(crate) filter: Option<String>,
    /// Run the vectors of this directory, which has the layout of the repository's vectors, instead of the embedded ones
    #[arg(long, value_name = "DIR")]
    pub(crate) corpus: Option<PathBuf>,
}

/// Runs the program on `args` and returns its exit code, or the failure that explains a code other than a verdict.
pub(crate) fn run(args: impl IntoIterator<Item = OsString>) -> Result<u8, Failure> {
    let cli = match Cli::try_parse_from(args) {
        Ok(cli) => cli,
        Err(error) => {
            let code = if error.use_stderr() { USAGE } else { 0 };
            let _ = error.print();
            return Ok(code);
        }
    };
    match cli.command {
        Command::Receipt(args) => receipt::run(&args),
        Command::Status(args) => status::run(&args),
        Command::Jcs(args) => canonicalize(&args),
        Command::Trust(TrustArgs {
            command: TrustCommand::Show(args),
        }) => trust::run_show(&args),
        Command::Trust(TrustArgs {
            command: TrustCommand::Update(args),
        }) => trust::run_update(&args),
        Command::Vectors(VectorsArgs {
            command: VectorsCommand::Run(args),
        }) => vectors::run(&args),
    }
}

fn canonicalize(args: &JcsArgs) -> Result<u8, Failure> {
    let bytes = crate::input::read(&args.file, "JSON file")?;
    let value = json::parse(&bytes).map_err(|error| {
        Failure::input(format!(
            "{}: {}: {error}",
            args.file.display(),
            error.code()
        ))
    })?;
    output::print(&jcs::to_vec(&value))?;
    Ok(0)
}
