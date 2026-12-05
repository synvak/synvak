//! `db-validate` (ADR-0005 §4, ADR-0010): every embedded entry has an inert
//! fixture with at least one positive and one negative case, and
//! `db/fixtures/` holds nothing else.

use std::collections::BTreeSet;
use std::fs::{self, FileType};
use std::path::Path;

use synvak_db::{Db, Fixture};

#[test]
fn every_entry_has_valid_inert_fixtures() {
    // `Ok` means every entry passed the schema, ADR-0005 rules, and E1.
    let db = Db::embedded().unwrap_or_else(|e| panic!("db/entries: {e}"));
    let ids: BTreeSet<&str> = db.entries().iter().map(|e| e.id.as_str()).collect();
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../db/fixtures");

    for (name, kind) in list(&root) {
        assert!(
            kind.is_dir(),
            "db/fixtures/{name}: only entry directories are allowed"
        );
        assert!(
            ids.contains(name.as_str()),
            "db/fixtures/{name}: no entry with this id"
        );
    }

    for id in &ids {
        let dir = root.join(id);
        let text = fs::read_to_string(dir.join("fixture.toml"))
            .unwrap_or_else(|e| panic!("{id}: missing db/fixtures/{id}/fixture.toml ({e})"));
        let mut requested = BTreeSet::new();
        Fixture::from_toml(id, &text, |name| {
            requested.insert(name.to_owned());
            fs::read(dir.join(name)).ok()
        })
        .unwrap_or_else(|e| panic!("{id}: {e}"));

        // Fail closed like build.rs: a stray file could be a live autorun config.
        for (name, kind) in list(&dir) {
            assert!(
                kind.is_file(),
                "{id}: {name} must be a regular file (no symlinks or directories)"
            );
            assert!(
                name == "fixture.toml" || requested.contains(&name),
                "{id}: {name} is not referenced by content_file"
            );
        }
    }
}

/// Directory items sorted by name, so failures are reported deterministically.
fn list(dir: &Path) -> Vec<(String, FileType)> {
    let read = fs::read_dir(dir).unwrap_or_else(|e| panic!("cannot read {}: {e}", dir.display()));
    let mut items: Vec<(String, FileType)> = read
        .map(|item| {
            let item = item.expect("directory entry");
            let name = item
                .file_name()
                .into_string()
                .unwrap_or_else(|n| panic!("non-UTF-8 name in {}: {n:?}", dir.display()));
            // `DirEntry::file_type` does not follow symlinks, so they are caught.
            (name, item.file_type().expect("file type"))
        })
        .collect();
    items.sort_by(|a, b| a.0.cmp(&b.0));
    items
}
