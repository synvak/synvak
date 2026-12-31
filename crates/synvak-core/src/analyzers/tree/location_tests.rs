//! Per-path cost and equivalence tests for database location lookups.

use std::collections::BTreeSet;

use proptest::prelude::*;
use synvak_db::Db;
use synvak_db::schema::Entry;

use super::lookup::DbLookup;
use crate::analyzers::glob::{glob_tries, matches_glob, reset_glob_tries};
use crate::analyzers::signals::entry_severity;
use crate::finding::Severity;
use crate::path::RepoPath;

fn entry_toml(id: &str, paths: &BTreeSet<String>, case_sensitive: bool) -> String {
    let paths: Vec<String> = paths.iter().map(|p| format!("\"{p}\"")).collect();
    let trigger = if id.contains("critical") {
        "auto"
    } else {
        "auto_after_consent"
    };
    let gate = if id.contains("critical") {
        "none"
    } else {
        "trust"
    };
    format!(
        r#"
id = "{id}"
status = "active"
title = "T"
description = "D"
format = "text"
execution_context = "host"
platforms = ["linux"]
paths = [{}]
case_sensitive = {case_sensitive}

[[tools]]
name = "t"
trigger = "{trigger}"
gate = "{gate}"

[[evidence]]
url = "https://example.com/doc"
kind = "official_doc"
checked_at = "2026-12-04"
"#,
        paths.join(", ")
    )
}

fn database(unrelated_entries: usize) -> Db {
    let mut files: Vec<(String, String)> = vec![(
        "ide/ide.test.zzz-critical.toml".to_owned(),
        entry_toml(
            "ide.test.zzz-critical",
            &BTreeSet::from([".auto/run.json".to_owned()]),
            false,
        ),
    )];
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
    let small_db = database(8);
    let large_db = database(256);
    let small = DbLookup::new(&small_db);
    let large = DbLookup::new(&large_db);
    let file = RepoPath::new(b".auto/run.json".to_vec()).expect("path");
    let dir = RepoPath::new(b".auto".to_vec()).expect("path");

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

    let small_severity = count_tries(|| {
        assert_eq!(
            small.unanalyzed_severity_for_location(&dir, true),
            Severity::Critical
        );
    });
    let large_severity = count_tries(|| {
        assert_eq!(
            large.unanalyzed_severity_for_location(&dir, true),
            Severity::Critical
        );
    });
    assert_eq!(small_severity, large_severity);
    assert!(small_severity <= 4, "{small_severity}");
}

fn reference_covers_location(entry: &Entry, path: &RepoPath, include_recursive: bool) -> bool {
    entry.paths.iter().any(|pattern| {
        if (include_recursive && pattern.starts_with("**/"))
            || matches_glob(pattern, path, entry.case_sensitive)
        {
            return true;
        }
        let segments: Vec<&str> = pattern.split('/').collect();
        let dirs = &segments[..segments.len().saturating_sub(1)];
        (1..=dirs.len()).any(|k| {
            if dirs[k - 1] == "**" {
                include_recursive
                    && (k == 1
                        || matches_glob(&dirs[..k - 1].join("/"), path, entry.case_sensitive)
                        || matches_glob(&dirs[..k].join("/"), path, entry.case_sensitive))
            } else {
                matches_glob(&dirs[..k].join("/"), path, entry.case_sensitive)
            }
        })
    })
}

fn reference_catalog(db: &Db, path: &RepoPath) -> bool {
    db.entries()
        .iter()
        .any(|entry| reference_covers_location(entry, path, false))
}

fn reference_severity(db: &Db, path: &RepoPath, include_recursive: bool) -> Severity {
    if db.entries().iter().any(|entry| {
        entry_severity(entry) == Severity::Critical
            && reference_covers_location(entry, path, include_recursive)
    }) {
        Severity::Critical
    } else {
        Severity::High
    }
}

fn location_patterns() -> impl Strategy<Value = String> {
    const DIRS: &[&str] = &["a", "A", ".auto", "Dir", "*", "d*", "**"];
    const FILES: &[&str] = &["b", "B", "run.json", "*.json", "*", "b*"];
    (
        prop::collection::vec(prop::sample::select(DIRS), 0..3),
        prop::sample::select(FILES),
    )
        .prop_map(|(mut dirs, file)| {
            dirs.push(file);
            dirs.join("/")
        })
}

fn query_paths() -> impl Strategy<Value = Vec<String>> {
    const SEGS: &[&str] = &[
        "a", "A", "b", "B", ".auto", "Dir", "d1", "s1", "run.json", "run.JSON", "x.json",
        "file.txt",
    ];
    prop::collection::vec(
        prop::collection::vec(prop::sample::select(SEGS), 1..4).prop_map(|segs| segs.join("/")),
        1..16,
    )
}

fn concrete_prefixes(pattern: &str) -> Vec<RepoPath> {
    let segments: Vec<&str> = pattern.split('/').collect();
    let mut out = Vec::new();
    for end in 1..=segments.len() {
        for globstar in ["a", "d1"] {
            let mapped: Vec<String> = segments[..end]
                .iter()
                .map(|seg| {
                    if *seg == "**" {
                        globstar.to_owned()
                    } else {
                        let replaced = seg.replace('*', "x");
                        if replaced.is_empty() {
                            "x".to_owned()
                        } else {
                            replaced
                        }
                    }
                })
                .collect();
            if let Ok(path) = RepoPath::new(mapped.join("/").into_bytes()) {
                out.push(path);
            }
        }
    }
    out
}

proptest! {
    #![proptest_config(ProptestConfig {
        cases: 128,
        failure_persistence: None,
        ..ProptestConfig::default()
    })]

    #[test]
    fn location_lookup_equals_full_scan_on_generated_databases(
        specs in prop::collection::vec(
            (prop::collection::btree_set(location_patterns(), 1..3), any::<bool>()),
            1..5,
        ),
        extra_queries in query_paths(),
    ) {
        let files: Vec<(String, String)> = specs
            .iter()
            .enumerate()
            .map(|(n, (paths, case_sensitive))| {
                let id = if n % 2 == 0 {
                    format!("ide.test.critical-{n}")
                } else {
                    format!("ide.test.high-{n}")
                };
                (format!("ide/{id}.toml"), entry_toml(&id, paths, *case_sensitive))
            })
            .collect();
        let borrowed: Vec<(&str, &str)> = files
            .iter()
            .map(|(p, t)| (p.as_str(), t.as_str()))
            .collect();
        let db = Db::from_files(&borrowed).expect("generated db is valid");
        let lookup = DbLookup::new(&db);
        let mut paths: Vec<RepoPath> = extra_queries
            .iter()
            .filter_map(|p| RepoPath::new(p.as_bytes().to_vec()).ok())
            .collect();
        for entry in db.entries() {
            for pattern in &entry.paths {
                paths.extend(concrete_prefixes(pattern));
            }
        }
        for path in paths {
            prop_assert_eq!(
                lookup.is_catalog_location(&path),
                reference_catalog(&db, &path),
                "catalog location for {:?}",
                path
            );
            for include_recursive in [false, true] {
                prop_assert_eq!(
                    lookup.unanalyzed_severity_for_location(&path, include_recursive),
                    reference_severity(&db, &path, include_recursive),
                    "severity for {:?} (recursive={})",
                    path,
                    include_recursive
                );
            }
        }
    }
}
