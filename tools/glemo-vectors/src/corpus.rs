//! The files of the corpus, how they reach the disk and how a tree on disk is compared with them.

use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::fs::{self, OpenOptions};
use std::io::{self, Write};
use std::path::{Path, PathBuf};

/// The directories and files of a corpus directory that the emitter owns; anything else there, such as `LICENSE`, is
/// not part of the corpus.
pub const OWNED: [&str; 9] = [
    "README.md",
    "TV-C",
    "TV-K",
    "TV-R",
    "TV-P",
    "TV-S",
    "fixtures",
    "keys",
    "MANIFEST.json",
];

/// Every file of the corpus, by path relative to the output directory, with `/` as the separator.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Corpus {
    files: BTreeMap<String, Vec<u8>>,
}

/// The first way, in path order, in which a tree on disk differs from the corpus.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Difference {
    /// The file exists with other bytes.
    Changed(String),
    /// The file is generated and absent from the tree.
    Missing(String),
    /// The file is under an owned path of the tree and is not generated.
    Extra(String),
}

impl fmt::Display for Difference {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Changed(path) => write!(f, "{path} differs from the generated file"),
            Self::Missing(path) => write!(f, "{path} is generated but missing"),
            Self::Extra(path) => write!(f, "{path} is not generated"),
        }
    }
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

    /// Writes the corpus into `out`, a directory that this call creates.
    ///
    /// The missing parents of `out` are created first. Then `out` itself is created exclusively, so the call fails
    /// without writing anything if anything is at that path: a directory, a file or a symbolic link, live or dangling.
    /// Every directory and file inside it is created new. Nothing is ever replaced in place. On Unix `out` and every
    /// directory inside it are created with mode `0o700`, so that no other user can swap a directory for a link
    /// between two writes; the files keep the process umask.
    ///
    /// # Errors
    ///
    /// Returns an error naming `out` if it exists or cannot be created, and an error naming the file if a write inside
    /// it fails, in which case `out` is left incomplete.
    pub fn write(&self, out: &Path) -> io::Result<()> {
        if let Some(parent) = out.parent().filter(|parent| !parent.as_os_str().is_empty()) {
            fs::create_dir_all(parent).map_err(|error| {
                with_context(&error, format!("cannot create {}", parent.display()))
            })?;
        }
        create_private_dir(out).map_err(|error| {
            if error.kind() == io::ErrorKind::AlreadyExists {
                with_context(
                    &error,
                    format!(
                        "{} already exists; generate writes only into a directory it creates, so give a path where \
                         nothing exists",
                        out.display()
                    ),
                )
            } else {
                with_context(&error, format!("cannot create {}", out.display()))
            }
        })?;

        let mut made = BTreeSet::new();
        for (path, bytes) in &self.files {
            let relative = Path::new(path);
            let written = (|| {
                if let Some(parent) = relative.parent() {
                    let mut prefix = out.to_path_buf();
                    for component in parent.components() {
                        prefix.push(component);
                        if made.insert(prefix.clone()) {
                            create_private_dir(&prefix)?;
                        }
                    }
                }
                OpenOptions::new()
                    .write(true)
                    .create_new(true)
                    .open(out.join(relative))?
                    .write_all(bytes)
            })();
            written.map_err(|error| {
                with_context(
                    &error,
                    format!(
                        "cannot write {}; {} is incomplete and must be removed",
                        out.join(relative).display(),
                        out.display()
                    ),
                )
            })?;
        }
        Ok(())
    }

    /// Compares the corpus byte for byte with the files the emitter owns under `dir`, reading and never writing.
    ///
    /// Returns `None` when they are the same files with the same bytes, and otherwise the first [`Difference`] in path
    /// order. Entries of `dir` outside [`OWNED`] are ignored.
    ///
    /// # Errors
    ///
    /// Returns an error naming the path if `dir` is not a readable directory or if an owned path holds a symbolic link
    /// or cannot be read.
    pub fn compare(&self, dir: &Path) -> io::Result<Option<Difference>> {
        let metadata = fs::metadata(dir)
            .map_err(|error| with_context(&error, format!("cannot read {}", dir.display())))?;
        if !metadata.is_dir() {
            return Err(io::Error::other(format!(
                "{} is not a directory",
                dir.display()
            )));
        }
        let found = read_owned(dir)?;
        let paths: BTreeSet<&String> = self.files.keys().chain(found.keys()).collect();
        Ok(paths
            .into_iter()
            .find_map(|path| match (self.files.get(path), found.get(path)) {
                (Some(expected), Some(actual)) if expected == actual => None,
                (Some(_), Some(_)) => Some(Difference::Changed(path.clone())),
                (Some(_), None) => Some(Difference::Missing(path.clone())),
                (None, _) => Some(Difference::Extra(path.clone())),
            }))
    }
}

fn create_private_dir(path: &Path) -> io::Result<()> {
    let mut builder = fs::DirBuilder::new();
    #[cfg(unix)]
    std::os::unix::fs::DirBuilderExt::mode(&mut builder, 0o700);
    builder.create(path)
}

fn with_context(error: &io::Error, context: String) -> io::Error {
    io::Error::new(error.kind(), format!("{context}: {error}"))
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
/// Returns the first I/O error, naming its path, and an error for a symbolic link at or under an owned path.
pub fn read_owned(dir: &Path) -> io::Result<BTreeMap<String, Vec<u8>>> {
    fn visit(base: &Path, path: &Path, out: &mut BTreeMap<String, Vec<u8>>) -> io::Result<()> {
        let context =
            |error: io::Error| with_context(&error, format!("cannot read {}", path.display()));
        let metadata = match fs::symlink_metadata(path) {
            Ok(metadata) => metadata,
            Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(()),
            Err(error) => return Err(context(error)),
        };
        if metadata.file_type().is_symlink() {
            return Err(io::Error::other(format!(
                "{} is a symbolic link",
                path.display()
            )));
        }
        if metadata.is_dir() {
            let mut entries: Vec<PathBuf> = fs::read_dir(path)
                .map_err(context)?
                .map(|entry| entry.map(|entry| entry.path()))
                .collect::<io::Result<_>>()
                .map_err(context)?;
            entries.sort();
            for entry in entries {
                visit(base, &entry, out)?;
            }
        } else {
            let relative = path.strip_prefix(base).map_err(io::Error::other)?;
            out.insert(
                relative.to_string_lossy().replace('\\', "/"),
                fs::read(path).map_err(context)?,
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
