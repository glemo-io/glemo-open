//! Embeds the conformance corpus of the workspace into the binary, so that `vectors run` needs no files.

use core::fmt::Write as _;
use std::fs;
use std::path::{Path, PathBuf};
use std::{env, io};

const SUITES: [&str; 6] = ["TV-C", "TV-K", "TV-R", "TV-P", "TV-S", "fixtures"];
const PARTS: [&str; 2] = ["input", "expected"];

fn main() {
    let root = PathBuf::from(
        env::var_os("CARGO_MANIFEST_DIR").expect("Cargo sets the manifest directory"),
    )
    .join("../../vectors");
    println!("cargo:rerun-if-changed={}", root.display());
    let table = table(&root).unwrap_or_else(|error| {
        panic!(
            "the conformance corpus cannot be read from {}: {error}",
            root.display()
        )
    });
    let out = PathBuf::from(env::var_os("OUT_DIR").expect("Cargo sets the output directory"));
    fs::write(out.join("corpus.rs"), table).expect("the corpus table is written");
}

fn table(root: &Path) -> io::Result<String> {
    let mut table = String::from("pub(crate) static EMBEDDED: &[(&str, &[u8])] = &[\n");
    let manifest = fs::canonicalize(root.join("MANIFEST.json"))?;
    writeln!(
        table,
        "    (\"MANIFEST.json\", include_bytes!({:?})),",
        manifest.display().to_string()
    )
    .expect("writing to a string");
    for suite in SUITES {
        for vector in sorted(&root.join(suite))? {
            if !vector.is_dir() {
                continue;
            }
            for part in PARTS {
                let dir = vector.join(part);
                if !dir.is_dir() {
                    continue;
                }
                for file in sorted(&dir)? {
                    if !file.is_file() {
                        return Err(io::Error::other(format!(
                            "{} is not a regular file",
                            file.display()
                        )));
                    }
                    let key = format!("{suite}/{}/{part}/{}", name(&vector), name(&file));
                    let path = fs::canonicalize(&file)?;
                    writeln!(
                        table,
                        "    ({key:?}, include_bytes!({:?})),",
                        path.display().to_string()
                    )
                    .expect("writing to a string");
                }
            }
        }
    }
    table.push_str("];\n");
    Ok(table)
}

fn sorted(dir: &Path) -> io::Result<Vec<PathBuf>> {
    let mut paths = fs::read_dir(dir)?
        .map(|entry| entry.map(|entry| entry.path()))
        .collect::<io::Result<Vec<_>>>()?;
    paths.sort();
    Ok(paths)
}

fn name(path: &Path) -> String {
    path.file_name()
        .expect("a path of the corpus has a name")
        .to_string_lossy()
        .into_owned()
}
