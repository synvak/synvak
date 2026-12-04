//! Embeds `db/entries/**/*.toml` into the binary (ADR-0005).
//!
//! Only lists files and emits `include_str!` calls: no parsing, no network,
//! and no paths outside the repository (ADR-0007). Parsing happens at runtime
//! so build and test share one code path.

use std::fmt::Write as _;
use std::fs;
use std::path::{Path, PathBuf};

fn main() {
    let manifest =
        PathBuf::from(std::env::var_os("CARGO_MANIFEST_DIR").expect("CARGO_MANIFEST_DIR"));
    let entries = manifest.join("../../db/entries");
    println!("cargo:rerun-if-changed={}", entries.display());

    // Fail closed: a missing directory must not silently embed an empty DB.
    let mut files = Vec::new();
    collect_toml(&entries, &entries, &mut files);
    // Sorted so the generated list is identical on every OS and filesystem.
    files.sort();

    let mut out = String::from("pub(crate) static ENTRY_FILES: &[(&str, &str)] = &[\n");
    for (rel, abs) in &files {
        let _ = writeln!(out, "    ({rel:?}, include_str!({abs:?})),");
    }
    out.push_str("];\n");

    let dest = PathBuf::from(std::env::var_os("OUT_DIR").expect("OUT_DIR")).join("entry_files.rs");
    fs::write(dest, out).expect("write entry_files.rs");
}

fn collect_toml(root: &Path, dir: &Path, files: &mut Vec<(String, String)>) {
    let read = fs::read_dir(dir).unwrap_or_else(|e| panic!("cannot read {}: {e}", dir.display()));
    for item in read {
        let path = item.expect("directory entry").path();
        if path.is_dir() {
            collect_toml(root, &path, files);
        } else if path.extension().is_some_and(|ext| ext == "toml") {
            let rel = path.strip_prefix(root).expect("path under root");
            // Forward slashes keep the relative name OS-independent.
            let rel = rel
                .components()
                .map(|c| c.as_os_str().to_str().expect("UTF-8 entry path"))
                .collect::<Vec<_>>()
                .join("/");
            // Not canonicalized: on Windows that yields a verbatim `\\?\` path.
            files.push((rel, path.to_str().expect("UTF-8 path").to_owned()));
        }
    }
}
