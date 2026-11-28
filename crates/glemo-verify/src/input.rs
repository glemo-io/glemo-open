//! Reading input files and the clock.

use crate::output::Failure;
use std::fs::{self, File};
use std::io::Read;
use std::path::Path;
use std::time::{SystemTime, UNIX_EPOCH};

/// The largest file the program reads, in bytes. The profile limits a receipt to 256 KiB and a trust bundle is
/// smaller than 1 MiB; the other inputs are larger, and none is allowed to fill the memory.
pub(crate) const MAX_INPUT_BYTES: u64 = 16 * 1024 * 1024;

/// Reads the regular file at `path`, which is described to the user as `what`.
pub(crate) fn read(path: &Path, what: &str) -> Result<Vec<u8>, Failure> {
    let unreadable = |reason: &dyn core::fmt::Display| {
        Failure::input(format!("cannot read {what} {}: {reason}", path.display()))
    };
    let metadata = fs::metadata(path).map_err(|error| unreadable(&error))?;
    if !metadata.is_file() {
        return Err(unreadable(&"not a regular file"));
    }
    let too_large = || unreadable(&format!("larger than {MAX_INPUT_BYTES} bytes"));
    if metadata.len() > MAX_INPUT_BYTES {
        return Err(too_large());
    }
    let mut bytes = Vec::new();
    File::open(path)
        .and_then(|file| file.take(MAX_INPUT_BYTES + 1).read_to_end(&mut bytes))
        .map_err(|error| unreadable(&error))?;
    if u64::try_from(bytes.len()).map_or(true, |length| length > MAX_INPUT_BYTES) {
        return Err(too_large());
    }
    Ok(bytes)
}

/// Reads a text file and removes the whitespace around it.
pub(crate) fn read_text(path: &Path, what: &str) -> Result<String, Failure> {
    let bytes = read(path, what)?;
    String::from_utf8(bytes)
        .map(|text| text.trim().to_owned())
        .map_err(|_| {
            Failure::input(format!(
                "cannot read {what} {}: not UTF-8 text",
                path.display()
            ))
        })
}

/// `now` as given, or else the system clock: the only place where the program reads one.
pub(crate) fn now(given: Option<u64>) -> Result<u64, Failure> {
    if let Some(now) = given {
        return Ok(now);
    }
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|elapsed| elapsed.as_secs())
        .map_err(|_| Failure::usage("the system clock is before 1970: pass --now <unix seconds>"))
}
