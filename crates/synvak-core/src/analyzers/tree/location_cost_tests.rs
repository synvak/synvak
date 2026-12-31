//! Per-path cost regression tests for database location lookups.

use std::collections::BTreeSet;

use synvak_db::Db;

use super::location_tests::entry_toml;
use super::lookup::DbLookup;
use crate::analyzers::glob::{glob_tries, reset_glob_tries};
use crate::finding::Severity;
use crate::path::RepoPath;

fn database(shared_auto_entries: usize, unrelated_entries: usize) -> Db {
    let mut files: Vec<(String, String)> = vec![
        (
            "ide/ide.test.zzz-critical.toml".to_owned(),
            entry_toml(
                "ide.test.zzz-critical",
                &BTreeSet::from([".auto/run.json".to_owned()]),
                false,
            ),
        ),
        (
            "ide/ide.test.critical-recursive.toml".to_owned(),
            entry_toml(
                "ide.test.critical-recursive",
                &BTreeSet::from(["**/recursive.json".to_owned()]),
                false,
            ),
        ),
    ];
    for i in 0..shared_auto_entries {
        let id = format!("ide.test.critical-shared-{i}");
        files.push((
            format!("ide/{id}.toml"),
            entry_toml(
                &id,
                &BTreeSet::from([format!(".auto/shared-{i}.json")]),
                false,
            ),
        ));
    }
    for i in 0..unrelated_entries {
        let id = format!("ide.test.unrelated-{i}");
        files.push((
            format!("ide/{id}.toml"),
            entry_toml(
                &id,
                &BTreeSet::from([format!("case-{i}/file-{i}.txt")]),
                false,
            ),
        ));
    }
    let borrowed: Vec<(&str, &str)> = files
        .iter()
        .map(|(p, t)| (p.as_str(), t.as_str()))
        .collect();
    Db::from_files(&borrowed).expect("generated db is valid")
}

fn count_tries(run: impl FnOnce()) -> u64 {
    reset_glob_tries();
    run();
    glob_tries()
}

#[test]
fn per_path_glob_tries_do_not_grow_with_database_entries() {
    let small_db = database(1, 8);
    let large_db = database(64, 256);
    let small = DbLookup::new(&small_db);
    let large = DbLookup::new(&large_db);
    let file = RepoPath::new(b".auto/run.json".to_vec()).expect("path");
    let dir = RepoPath::new(b".auto".to_vec()).expect("path");
    let unmatched = RepoPath::new(b"other/.auto".to_vec()).expect("path");

    let small_match = count_tries(|| {
        assert_eq!(small.matching_entries(&file).len(), 1);
    });
    let large_match = count_tries(|| {
        assert_eq!(large.matching_entries(&file).len(), 1);
    });
    assert_eq!(small_match, large_match);
    assert!(small_match <= 2, "{small_match}");

    let small_location = count_tries(|| assert!(small.is_catalog_location(&dir)));
    let large_location = count_tries(|| assert!(large.is_catalog_location(&dir)));
    assert_eq!(small_location, large_location);
    assert!(small_location <= 2, "{small_location}");

    // Shared `.auto/` entries must collapse to one glob try, and a recursive
    // Critical entry resolves severity without trying any glob.
    let small_unmatched = count_tries(|| assert!(!small.is_catalog_location(&unmatched)));
    let large_unmatched = count_tries(|| assert!(!large.is_catalog_location(&unmatched)));
    assert_eq!(small_unmatched, large_unmatched);
    assert!(small_unmatched <= 2, "{small_unmatched}");

    let small_severity = count_tries(|| {
        assert_eq!(
            small.unanalyzed_severity_for_location(&unmatched, true),
            Severity::Critical
        );
    });
    let large_severity = count_tries(|| {
        assert_eq!(
            large.unanalyzed_severity_for_location(&unmatched, true),
            Severity::Critical
        );
    });
    assert_eq!(small_severity, 0);
    assert_eq!(small_severity, large_severity);
}
