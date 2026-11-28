//! The files of the corpus and how they reach the disk.

use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::fs;
use std::io;
use std::path::{Path, PathBuf};

/// The directories and files of the output directory that the emitter owns, and rewrites completely.
pub const OWNED: [&str; 7] = [
    "README.md",
    "TV-C",
    "TV-K",
    "TV-R",
    "fixtures",
    "keys",
    "MANIFEST.json",
];

/// Every file of the corpus, by path relative to the output directory, with `/` as the separator.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Corpus {
    files: BTreeMap<String, Vec<u8>>,
}

impl Corpus {
    pub(crate) fn insert(&mut self, path: impl Into<String>, bytes: impl Into<Vec<u8>>) {
        let path = path.into();
        let previous = self.files.insert(path.clone(), bytes.into());
        assert!(previous.is_none(), "{path} is generated twice");
    }

    /// The files in path order.
    #[must_use]
    pub fn files(&self) -> &BTreeMap<String, Vec<u8>> {
        &self.files
    }

    /// The SHA-256 of the tree: for each file in path order, the length and the bytes of its path and of its content.
    #[must_use]
    pub fn tree_hash(&self) -> [u8; 32] {
        hash_entries(
            self.files
                .iter()
                .map(|(path, bytes)| (path.clone(), bytes.clone())),
        )
    }

    /// Replaces what the emitter owns in `out` with this corpus.
    ///
    /// # Errors
    ///
    /// Returns the first I/O error.
    pub fn write(&self, out: &Path) -> io::Result<()> {
        for owned in OWNED {
            remove_without_following(&out.join(owned))?;
        }
        for (path, bytes) in &self.files {
            let target = out.join(path);
            if let Some(parent) = target.parent() {
                fs::create_dir_all(parent)?;
            }
            fs::write(target, bytes)?;
        }
        Ok(())
    }
}

/// Removes `path` whatever it is. A symbolic link, live or dangling, is unlinked and never followed, so nothing outside
/// the output directory is read, written or deleted through it; the same holds for every link inside a directory,
/// which `remove_dir_all` unlinks without entering.
fn remove_without_following(path: &Path) -> io::Result<()> {
    match fs::symlink_metadata(path) {
        Ok(metadata) if metadata.file_type().is_dir() => fs::remove_dir_all(path),
        Ok(_) => fs::remove_file(path),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(error) => Err(error),
    }
}

fn hash_entries(entries: impl Iterator<Item = (String, Vec<u8>)>) -> [u8; 32] {
    let mut hasher = Sha256::new();
    for (path, bytes) in entries {
        hasher.update(u64::try_from(path.len()).unwrap_or(u64::MAX).to_be_bytes());
        hasher.update(path.as_bytes());
        hasher.update(u64::try_from(bytes.len()).unwrap_or(u64::MAX).to_be_bytes());
        hasher.update(&bytes);
    }
    hasher.finalize().into()
}

/// The files the emitter owns under `dir`, by relative path with `/` as the separator.
///
/// # Errors
///
/// Returns the first I/O error.
pub fn read_owned(dir: &Path) -> io::Result<BTreeMap<String, Vec<u8>>> {
    fn visit(base: &Path, path: &Path, out: &mut BTreeMap<String, Vec<u8>>) -> io::Result<()> {
        let metadata = match fs::symlink_metadata(path) {
            Ok(metadata) => metadata,
            Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(()),
            Err(error) => return Err(error),
        };
        if metadata.file_type().is_symlink() {
            return Err(io::Error::other(format!(
                "{} is a symbolic link",
                path.display()
            )));
        }
        if metadata.is_dir() {
            let mut entries: Vec<PathBuf> = fs::read_dir(path)?
                .map(|entry| entry.map(|entry| entry.path()))
                .collect::<io::Result<_>>()?;
            entries.sort();
            for entry in entries {
                visit(base, &entry, out)?;
            }
        } else {
            let relative = path.strip_prefix(base).map_err(io::Error::other)?;
            out.insert(
                relative.to_string_lossy().replace('\\', "/"),
                fs::read(path)?,
            );
        }
        Ok(())
    }
    let mut out = BTreeMap::new();
    for owned in OWNED {
        visit(dir, &dir.join(owned), &mut out)?;
    }
    Ok(out)
}

/// The tree hash of what the emitter owns under `dir`; equal to [`Corpus::tree_hash`] for a directory written by
/// [`Corpus::write`].
///
/// # Errors
///
/// Returns the first I/O error.
pub fn dir_tree_hash(dir: &Path) -> io::Result<[u8; 32]> {
    Ok(hash_entries(read_owned(dir)?.into_iter()))
}
