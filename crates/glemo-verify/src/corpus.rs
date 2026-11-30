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

const MANIFEST: &str = "MANIFEST.json";
const README: &str = "README.md";

const SUITES: [(&str, Kind); 6] = [
    ("TV-C", Kind::Canonical),
    ("TV-K", Kind::TrustBundle),
    ("TV-R", Kind::Receipt),
    ("TV-P", Kind::Receipt),
    ("TV-S", Kind::Receipt),
    ("fixtures", Kind::Fixture),
];

/// A vector: its name, the files of its `input` and `expected` directories by path from the vector, and why each
/// entry that no vector has is wrong: anything in the vector directory besides `input/`, `expected/` and `README.md`,
/// and anything in `input/` or `expected/` that is not a regular file.
#[derive(Debug)]
pub(crate) struct Vector {
    pub(crate) name: String,
    pub(crate) kind: Kind,
    pub(crate) files: BTreeMap<String, Vec<u8>>,
    pub(crate) strays: Vec<String>,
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
            strays: Vec::new(),
        }
    }
}

/// The vectors and the manifest that list them.
#[derive(Debug)]
pub(crate) struct Corpus {
    pub(crate) manifest: Vec<u8>,
    pub(crate) vectors: Vec<Vector>,
}

/// The corpus that was embedded when the program was built.
pub(crate) fn embedded() -> Corpus {
    let manifest = EMBEDDED
        .iter()
        .find(|(path, _)| *path == MANIFEST)
        .map(|(_, bytes)| bytes.to_vec())
        .unwrap_or_default();
    let mut vectors: BTreeMap<(&str, &str), Vector> = BTreeMap::new();
    for (path, bytes) in EMBEDDED {
        if *path == MANIFEST {
            continue;
        }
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
    Corpus {
        manifest,
        vectors: vectors.into_values().collect(),
    }
}

/// The corpus of the directory `root`, which has the layout of the `vectors` directory of the repository.
pub(crate) fn from_directory(root: &Path) -> Result<Corpus, Failure> {
    let manifest = input::read_json(&root.join(MANIFEST), "conformance manifest")?;
    let mut vectors = Vec::new();
    for (suite, kind) in SUITES {
        let directory = root.join(suite);
        if !directory.is_dir() {
            continue;
        }
        let mut entries = list(&directory)?;
        entries.sort();
        for entry in entries {
            let name = entry
                .file_name()
                .map(|name| name.to_string_lossy().into_owned());
            let Some(name) = name else { continue };
            if !entry.is_dir() {
                if name == README && entry.is_file() {
                    continue;
                }
                return Err(Failure::input(format!(
                    "{suite}/{name} is not a conformance vector"
                )));
            }
            let mut vector = Vector::new(suite, kind, &name);
            let mut owned = list(&entry)?;
            owned.sort();
            for path in owned {
                let leaf = path
                    .file_name()
                    .map(|leaf| leaf.to_string_lossy().into_owned())
                    .unwrap_or_default();
                let known = match leaf.as_str() {
                    "input" | "expected" => path.is_dir(),
                    README => path.is_file(),
                    _ => false,
                };
                if !known {
                    vector
                        .strays
                        .push(format!("{leaf} is not part of a vector"));
                }
            }
            for part in ["input", "expected"] {
                let folder = entry.join(part);
                if !folder.is_dir() {
                    continue;
                }
                let mut files = list(&folder)?;
                files.sort();
                for file in files {
                    let Some(leaf) = file
                        .file_name()
                        .map(|leaf| leaf.to_string_lossy().into_owned())
                    else {
                        continue;
                    };
                    if file.is_file() {
                        let bytes = input::read(&file, "vector file")?;
                        vector.files.insert(format!("{part}/{leaf}"), bytes);
                    } else {
                        vector
                            .strays
                            .push(format!("{part}/{leaf} is not a regular file"));
                    }
                }
            }
            if vector.files.contains_key("input/status-list.json")
                && vector.files.contains_key("input/status-list.jwt")
            {
                return Err(Failure::input(format!(
                    "{suite}/{name} holds both input/status-list.json and input/status-list.jwt; a vector has one status list token"
                )));
            }
            vectors.push(vector);
        }
    }
    if vectors.is_empty() {
        return Err(Failure::input(format!(
            "{} holds no conformance vectors (TV-C, TV-K, TV-R, TV-P, TV-S or fixtures)",
            root.display()
        )));
    }
    Ok(Corpus { manifest, vectors })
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
