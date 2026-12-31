//! Loaded database snapshot: validated entries, canonical bytes, and hash.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;
use std::sync::OnceLock;

use sha2::{Digest, Sha256};

use crate::canonical::Json;
use crate::error::{DbError, InvalidReason};
use crate::schema::Entry;
use crate::{SCHEMA_VERSION, to_json};

include!(concat!(env!("OUT_DIR"), "/entry_files.rs"));

/// Validated database with its canonical `synvak-db.json` bytes.
#[derive(Debug)]
pub struct Db {
    entries: Vec<Entry>,
    /// ASCII-lowercased literal last path segment to entry positions.
    by_file_name: BTreeMap<Vec<u8>, BTreeSet<usize>>,
    /// Positions of entries with a `*` in the last segment of some path.
    by_wildcard: BTreeSet<usize>,
    canonical: String,
    sha256: [u8; 32],
}

impl Db {
    /// Returns the database embedded at build time, parsed once per process.
    ///
    /// # Errors
    ///
    /// Returns the first [`DbError`] found in the embedded entries. CI runs the
    /// same check, so a released binary never hits this path.
    pub fn embedded() -> Result<&'static Self, DbError> {
        static DB: OnceLock<Result<Db, DbError>> = OnceLock::new();
        DB.get_or_init(|| Self::from_files(ENTRY_FILES))
            .as_ref()
            .map_err(Clone::clone)
    }

    /// Builds a database from `(relative path, TOML text)` pairs.
    ///
    /// Paths are relative to `db/entries/` and must be `<category>/<id>.toml`.
    /// Input order does not matter: entries are sorted by id.
    ///
    /// # Errors
    ///
    /// Returns [`DbError::Parse`] or [`DbError::Invalid`] for the first bad entry,
    /// a misplaced file, a duplicate id, or a dangling `superseded_by`.
    pub fn from_files(files: &[(&str, &str)]) -> Result<Self, DbError> {
        let mut by_id = BTreeMap::new();
        for (path, text) in files {
            let entry = Entry::from_toml(text).map_err(|e| match e {
                DbError::Parse { message } => DbError::Parse {
                    message: format!("{path}: {message}"),
                },
                other => other,
            })?;
            let category = entry.id.split('.').next().unwrap_or_default();
            if *path != format!("{category}/{}.toml", entry.id) {
                return Err(invalid(&entry.id, InvalidReason::MisplacedFile));
            }
            if by_id.contains_key(&entry.id) {
                return Err(invalid(&entry.id, InvalidReason::DuplicateId));
            }
            by_id.insert(entry.id.clone(), entry);
        }
        for entry in by_id.values() {
            if let Some(target) = &entry.superseded_by
                && !by_id.contains_key(target)
            {
                return Err(invalid(&entry.id, InvalidReason::DanglingSupersededBy));
            }
        }

        let entries: Vec<Entry> = by_id.into_values().collect();
        let mut doc = BTreeMap::new();
        doc.insert("schema_version", Json::Str(SCHEMA_VERSION.to_owned()));
        doc.insert(
            "entries",
            Json::Arr(entries.iter().map(to_json::entry).collect()),
        );
        let canonical = Json::Obj(doc).to_canonical();
        let sha256 = Sha256::digest(canonical.as_bytes()).into();
        let mut by_file_name: BTreeMap<Vec<u8>, BTreeSet<usize>> = BTreeMap::new();
        let mut by_wildcard = BTreeSet::new();
        for (at, entry) in entries.iter().enumerate() {
            for pattern in &entry.paths {
                let last = pattern.rsplit('/').next().unwrap_or(pattern);
                if last.contains('*') {
                    by_wildcard.insert(at);
                } else {
                    let name = last.as_bytes().to_ascii_lowercase();
                    by_file_name.entry(name).or_default().insert(at);
                }
            }
        }
        Ok(Self {
            entries,
            by_file_name,
            by_wildcard,
            canonical,
            sha256,
        })
    }

    /// Entries that could match a path ending in `file_name`, sorted by id and
    /// without duplicates.
    ///
    /// This is a superset: only the last segment of each pattern was compared,
    /// so the caller still checks the whole path.
    ///
    /// # Examples
    ///
    /// ```
    /// use synvak_db::Db;
    ///
    /// # fn main() -> Result<(), synvak_db::DbError> {
    /// let found = Db::embedded()?.candidates(b"Tasks.JSON");
    /// assert!(found.iter().any(|e| e.id == "ide.vscode.tasks-folder-open"));
    /// # Ok(())
    /// # }
    /// ```
    #[must_use]
    pub fn candidates(&self, file_name: &[u8]) -> Vec<&Entry> {
        let named = self
            .by_file_name
            .get(file_name.to_ascii_lowercase().as_slice());
        let found: BTreeSet<usize> = named
            .into_iter()
            .flatten()
            .chain(&self.by_wildcard)
            .copied()
            .collect();
        found.into_iter().map(|at| &self.entries[at]).collect()
    }

    /// Entries sorted by id.
    #[must_use]
    pub fn entries(&self) -> &[Entry] {
        &self.entries
    }

    /// Canonical `synvak-db.json` bytes (RFC 8785, trailing LF).
    #[must_use]
    pub fn canonical_json(&self) -> &str {
        &self.canonical
    }

    /// Lowercase hex SHA-256 of [`Self::canonical_json`], reported in every output.
    #[must_use]
    pub fn sha256_hex(&self) -> String {
        self.sha256
            .iter()
            .fold(String::with_capacity(64), |mut out, b| {
                let _ = write!(out, "{b:02x}");
                out
            })
    }
}

fn invalid(id: &str, reason: InvalidReason) -> DbError {
    DbError::Invalid {
        id: id.to_owned(),
        reason,
    }
}

#[cfg(test)]
mod candidates_tests;

#[cfg(test)]
mod tests {
    use super::Db;
    use crate::error::{DbError, InvalidReason};

    const ENTRY: &str = r#"
id = "ide.vscode.tasks-folder-open"
status = "active"
title = "T"
description = "D"
format = "jsonc"
execution_context = "host"
platforms = ["windows", "linux"]
paths = [".vscode/tasks.json"]

[[tools]]
name = "vscode"
trigger = "auto_after_consent"
gate = "trust"

[[evidence]]
url = "https://example.com/doc"
kind = "official_doc"
checked_at = "2026-12-04"
"#;

    const PATH: &str = "ide/ide.vscode.tasks-folder-open.toml";

    fn other_entry() -> String {
        ENTRY.replace("ide.vscode.tasks-folder-open", "ide.vscode.settings-x")
    }

    #[test]
    fn writes_golden_canonical_json() {
        let db = Db::from_files(&[(PATH, ENTRY)]).expect("valid db");
        let expected = concat!(
            r#"{"entries":[{"case_sensitive":false,"description":"D","effect":"direct_execution","evidence":[{"checked_at":"2026-12-04","#,
            r#""kind":"official_doc","url":"https://example.com/doc"}],"execution_context":"host","format":"jsonc","#,
            r#""id":"ide.vscode.tasks-folder-open","match":[],"paths":[".vscode/tasks.json"],"#,
            r#""platforms":["linux","windows"],"script_ref_fields":[],"status":"active","title":"T","#,
            r#""tools":[{"gate":"trust","name":"vscode","trigger":"auto_after_consent"}]}],"schema_version":"1.1"}"#,
            "\n"
        );
        assert_eq!(db.canonical_json(), expected);
    }

    #[test]
    fn output_is_independent_of_file_order() {
        let other = other_entry();
        let a = Db::from_files(&[(PATH, ENTRY), ("ide/ide.vscode.settings-x.toml", &other)])
            .expect("valid");
        let b = Db::from_files(&[("ide/ide.vscode.settings-x.toml", &other), (PATH, ENTRY)])
            .expect("valid");
        assert_eq!(a.canonical_json(), b.canonical_json());
        assert_eq!(a.sha256_hex(), b.sha256_hex());
        assert_eq!(a.entries()[0].id, "ide.vscode.settings-x");
    }

    #[test]
    fn hashes_canonical_bytes() {
        let db = Db::from_files(&[]).expect("empty db");
        assert_eq!(
            db.canonical_json(),
            "{\"entries\":[],\"schema_version\":\"1.1\"}\n"
        );
        assert_eq!(
            db.sha256_hex(),
            "455cd0d14b9070be41636d94499d108ef7f53c1fb4fa036f7389357dc6fcc26f"
        );
    }

    #[test]
    fn rejects_misplaced_duplicate_and_dangling_entries() {
        let reason = |files: &[(&str, &str)]| match Db::from_files(files) {
            Err(DbError::Invalid { reason, .. }) => reason,
            other => panic!("expected Invalid, got {other:?}"),
        };
        assert_eq!(
            reason(&[("x/wrong.toml", ENTRY)]),
            InvalidReason::MisplacedFile
        );
        assert_eq!(
            reason(&[(PATH, ENTRY), (PATH, ENTRY)]),
            InvalidReason::DuplicateId
        );
        let deprecated = other_entry().replace(
            "status = \"active\"",
            "status = \"deprecated\"\nsuperseded_by = \"ide.vscode.gone\"",
        );
        assert_eq!(
            reason(&[("ide/ide.vscode.settings-x.toml", &deprecated)]),
            InvalidReason::DanglingSupersededBy
        );
    }

    #[test]
    fn embedded_database_loads() {
        assert!(Db::embedded().is_ok());
    }
}
