//! The files of the corpus and how they reach the disk.

use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::fs::{self, OpenOptions};
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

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

    /// Replaces what the emitter owns in `out` with this corpus, refusing an `out` that is a symbolic link.
    ///
    /// # Errors
    ///
    /// See [`write_with`](Self::write_with).
    pub fn write(&self, out: &Path) -> io::Result<()> {
        self.write_with(out, WriteOptions::default())
    }

    /// Replaces what the emitter owns in `out` with this corpus.
    ///
    /// The whole corpus is first written into a staging directory that the call creates inside `out`, so on the same
    /// file system, with owner-only permissions and a name that did not exist; every file is created new, so an existing
    /// path or link is an error. Nothing in `out` has changed until that tree is complete. Then, for each owned entry,
    /// the old one is renamed into the staging directory and the new one is renamed into its place. A rename never
    /// follows a link at its destination, so a link planted at an owned path cannot receive a file. If a rename fails the
    /// entries already swapped are put back and the call fails. The staging directory is removed at the end.
    ///
    /// Only the last component of `out` is looked at: if it is a symbolic link the call fails unless
    /// `options.resolve_output_link` is set, and then the link is resolved once and the resolved directory is used.
    ///
    /// # Errors
    ///
    /// Returns the first I/O error, or an error if `out` is a link that is not to be resolved, is dangling or is not a
    /// directory.
    pub fn write_with(&self, out: &Path, mut options: WriteOptions<'_>) -> io::Result<()> {
        let out = prepare_output(out, options.resolve_output_link)?;
        let staging = Staging::create(&out)?;
        let (new, old) = (staging.path.join("new"), staging.path.join("old"));
        fs::create_dir(&new)?;
        fs::create_dir(&old)?;
        self.stage(&new)?;
        let mut notify = |phase: Phase<'_>| {
            if let Some(hook) = options.hook.as_mut() {
                hook(phase, &out);
            }
        };
        notify(Phase::Staged);

        let mut processed: Vec<&str> = Vec::new();
        for owned in OWNED {
            let destination = out.join(owned);
            match fs::rename(&destination, old.join(owned)) {
                Ok(()) => {}
                Err(error) if error.kind() == io::ErrorKind::NotFound => {}
                Err(error) => {
                    roll_back(&out, &old, &processed);
                    return Err(error);
                }
            }
            processed.push(owned);
            notify(Phase::OldMovedAside(owned));
            if let Err(error) = fs::rename(new.join(owned), &destination) {
                roll_back(&out, &old, &processed);
                return Err(error);
            }
        }
        Ok(())
    }

    fn stage(&self, new: &Path) -> io::Result<()> {
        let mut made = BTreeSet::new();
        for (path, bytes) in &self.files {
            let target = new.join(path);
            let mut prefix = new.to_path_buf();
            let Some(parent) = Path::new(path).parent() else {
                continue;
            };
            for component in parent.components() {
                prefix.push(component);
                if made.insert(prefix.clone()) {
                    fs::create_dir(&prefix)?;
                }
            }
            let mut file = OpenOptions::new()
                .write(true)
                .create_new(true)
                .open(target)?;
            file.write_all(bytes)?;
        }
        Ok(())
    }
}

/// A point of a write at which a test can act, called with the output directory.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Phase<'a> {
    /// The staging directory holds the complete corpus and nothing in the output directory has changed.
    Staged,
    /// The old entry of this name is out of the way and the new one is not in its place yet.
    OldMovedAside(&'a str),
}

/// The kind of closure a test passes to act at a [`Phase`].
pub type Hook<'a> = dyn FnMut(Phase<'_>, &Path) + 'a;

/// How [`Corpus::write_with`] treats the output directory.
#[derive(Default)]
pub struct WriteOptions<'h> {
    /// Resolve the output directory when it is a symbolic link instead of refusing it.
    pub resolve_output_link: bool,
    /// Called at each [`Phase`] with the output directory, to make a race deterministic in a test.
    pub hook: Option<&'h mut Hook<'h>>,
}

impl fmt::Debug for WriteOptions<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("WriteOptions")
            .field("resolve_output_link", &self.resolve_output_link)
            .field("hook", &self.hook.is_some())
            .finish()
    }
}

/// The directory to write into: `out` itself, or what it resolves to when it is a link the caller agreed to follow.
fn prepare_output(out: &Path, resolve: bool) -> io::Result<PathBuf> {
    match fs::symlink_metadata(out) {
        Ok(metadata) if metadata.file_type().is_symlink() => {
            if !resolve {
                return Err(io::Error::other(format!(
                    "{} is a symbolic link; pass --resolve-out-link to write into what it points to",
                    out.display()
                )));
            }
            let resolved = fs::canonicalize(out)?;
            if resolved.is_dir() {
                Ok(resolved)
            } else {
                Err(io::Error::other(format!(
                    "{} does not point to a directory",
                    out.display()
                )))
            }
        }
        Ok(metadata) if metadata.is_dir() => Ok(out.to_path_buf()),
        Ok(_) => Err(io::Error::other(format!(
            "{} is not a directory",
            out.display()
        ))),
        Err(error) if error.kind() == io::ErrorKind::NotFound => {
            fs::create_dir_all(out)?;
            Ok(out.to_path_buf())
        }
        Err(error) => Err(error),
    }
}

/// A private directory made by the call, removed when it goes out of scope.
struct Staging {
    path: PathBuf,
}

impl Staging {
    fn create(out: &Path) -> io::Result<Self> {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |elapsed| elapsed.as_nanos());
        for attempt in 0..64 {
            let path = out.join(format!(
                ".glemo-vectors-{}-{nanos}-{attempt}",
                std::process::id()
            ));
            let mut builder = fs::DirBuilder::new();
            #[cfg(unix)]
            {
                use std::os::unix::fs::DirBuilderExt;
                builder.mode(0o700);
            }
            match builder.create(&path) {
                Ok(()) => return Ok(Self { path }),
                Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {}
                Err(error) => return Err(error),
            }
        }
        Err(io::Error::other("no unused staging directory name"))
    }
}

impl Drop for Staging {
    fn drop(&mut self) {
        let _ = remove_without_following(&self.path);
    }
}

/// Puts the old entries back after a failed swap: whatever now stands at an owned path of `processed`, ours or planted,
/// is removed without being followed and the old entry returns.
fn roll_back(out: &Path, old: &Path, processed: &[&str]) {
    for owned in processed.iter().rev() {
        let _ = remove_without_following(&out.join(owned));
        let _ = fs::rename(old.join(owned), out.join(owned));
    }
}

/// Removes `path` whatever it is. A symbolic link, live or dangling, is unlinked and never followed, and the links inside
/// a directory are unlinked without being entered.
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
