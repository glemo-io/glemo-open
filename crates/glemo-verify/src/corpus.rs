//! The conformance vectors, embedded in the binary or read from a directory of the same layout (profile section 6.6).

use crate::input;
use crate::output::Failure;
use alloc::collections::BTreeMap;
use std::fs;
use std::path::Path;

include!(concat!(env!("OUT_DIR"), "/corpus.rs"));

/// What a vector exercises, which decides how it is run.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Kind {
    Canonical,
    TrustBundle,
    Receipt,
    Fixture,
}

const SUITES: [(&str, Kind); 4] = [
    ("TV-C", Kind::Canonical),
    ("TV-K", Kind::TrustBundle),
    ("TV-R", Kind::Receipt),
    ("fixtures", Kind::Fixture),
];

/// A vector: its name and the files of its `input` and `expected` directories, by path from the vector.
#[derive(Debug)]
pub(crate) struct Vector {
    pub(crate) name: String,
    pub(crate) kind: Kind,
    pub(crate) files: BTreeMap<String, Vec<u8>>,
}

impl Vector {
    fn new(suite: &str, kind: Kind, directory: &str) -> Self {
        let name = match kind {
            Kind::Fixture => format!("{suite}/{directory}"),
            _ => format!("TV-{directory}"),
        };
        Self {
            name,
            kind,
            files: BTreeMap::new(),
        }
    }
}

/// The vectors that were embedded when the program was built.
pub(crate) fn embedded() -> Vec<Vector> {
    let mut vectors: BTreeMap<(&str, &str), Vector> = BTreeMap::new();
    for (path, bytes) in EMBEDDED {
        let mut parts = path.splitn(3, '/');
        let (Some(suite), Some(directory), Some(file)) = (parts.next(), parts.next(), parts.next())
        else {
            continue;
        };
        let Some((_, kind)) = SUITES.iter().find(|(name, _)| *name == suite) else {
            continue;
        };
        vectors
            .entry((suite, directory))
            .or_insert_with(|| Vector::new(suite, *kind, directory))
            .files
            .insert(file.to_owned(), bytes.to_vec());
    }
    vectors.into_values().collect()
}

/// The vectors of the directory `root`, which has the layout of the `vectors` directory of the repository.
pub(crate) fn from_directory(root: &Path) -> Result<Vec<Vector>, Failure> {
    let mut vectors = Vec::new();
    for (suite, kind) in SUITES {
        let directory = root.join(suite);
        if !directory.is_dir() {
            continue;
        }
        let mut entries = list(&directory)?;
        entries.sort();
        for entry in entries.into_iter().filter(|entry| entry.is_dir()) {
            let name = entry
                .file_name()
                .map(|name| name.to_string_lossy().into_owned());
            let Some(name) = name else { continue };
            let mut vector = Vector::new(suite, kind, &name);
            for part in ["input", "expected"] {
                let folder = entry.join(part);
                if !folder.is_dir() {
                    continue;
                }
                for file in list(&folder)?.into_iter().filter(|file| file.is_file()) {
                    let Some(leaf) = file
                        .file_name()
                        .map(|leaf| leaf.to_string_lossy().into_owned())
                    else {
                        continue;
                    };
                    let bytes = input::read(&file, "vector file")?;
                    vector.files.insert(format!("{part}/{leaf}"), bytes);
                }
            }
            vectors.push(vector);
        }
    }
    if vectors.is_empty() {
        return Err(Failure::input(format!(
            "{} holds no conformance vectors (TV-C, TV-K, TV-R or fixtures)",
            root.display()
        )));
    }
    Ok(vectors)
}

fn list(directory: &Path) -> Result<Vec<std::path::PathBuf>, Failure> {
    let unreadable = |error: std::io::Error| {
        Failure::input(format!(
            "cannot read directory {}: {error}",
            directory.display()
        ))
    };
    fs::read_dir(directory)
        .map_err(unreadable)?
        .map(|entry| entry.map(|entry| entry.path()).map_err(unreadable))
        .collect()
}
