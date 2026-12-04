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
        let item = item.expect("directory entry");
        let path = item.path();
        // `DirEntry::file_type` does not follow symlinks: a link could point
        // outside the repository, which ADR-0007 forbids build.rs to read.
        let kind = item.file_type().expect("file type");
        if kind.is_symlink() {
            panic!("symlink not allowed in db/entries: {}", path.display());
        } else if kind.is_dir() {
            collect_toml(root, &path, files);
        } else if path.file_name().is_some_and(|n| n == ".gitkeep") {
            continue;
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
        } else {
            // Fail closed: a typo like `entry.tml` must not silently drop an entry.
            panic!("unexpected file in db/entries: {}", path.display());
        }
    }
}
