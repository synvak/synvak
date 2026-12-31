//! Differential equivalence tests for database location lookups.

use std::cell::Cell;
use std::collections::BTreeSet;

use proptest::prelude::*;
use proptest::test_runner::TestRunner;
use synvak_db::Db;
use synvak_db::schema::Entry;

use super::lookup::DbLookup;
use crate::analyzers::glob::matches_glob;
use crate::analyzers::signals::entry_severity;
use crate::finding::Severity;
use crate::path::RepoPath;

const CASES: u32 = 128;

pub(super) fn entry_toml(id: &str, paths: &BTreeSet<String>, case_sensitive: bool) -> String {
    let paths: Vec<String> = paths.iter().map(|p| format!("\"{p}\"")).collect();
    let (trigger, gate) = if id.contains("critical") {
        ("auto", "none")
    } else {
        ("auto_after_consent", "trust")
    };
    format!(
        "id = \"{id}\"\nstatus = \"active\"\ntitle = \"T\"\ndescription = \"D\"\n\
         format = \"text\"\nexecution_context = \"host\"\nplatforms = [\"linux\"]\n\
         paths = [{}]\ncase_sensitive = {case_sensitive}\n\n\
         [[tools]]\nname = \"t\"\ntrigger = \"{trigger}\"\ngate = \"{gate}\"\n\n\
         [[evidence]]\nurl = \"https://example.com/doc\"\nkind = \"official_doc\"\n\
         checked_at = \"2026-12-04\"\n",
        paths.join(", ")
    )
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

fn non_utf8_paths() -> Vec<RepoPath> {
    [
        &b"\xff/run.json"[..],
        b"a/\xff/run.json",
        b"\xff/build.rs",
        b"\xff/.envrc",
    ]
    .into_iter()
    .filter_map(|raw| RepoPath::new(raw.to_vec()).ok())
    .collect()
}

#[derive(Default)]
struct Coverage {
    catalog: Cell<u32>,
    critical: Cell<u32>,
    non_utf8: Cell<u32>,
    non_utf8_match: Cell<u32>,
}

impl Coverage {
    fn record(&self, db: &Db, path: &RepoPath) {
        let catalog = reference_catalog(db, path);
        let critical = reference_severity(db, path, true) == Severity::Critical;
        let bump = |counter: &Cell<u32>, hit: bool| counter.set(counter.get() + u32::from(hit));
        bump(&self.catalog, catalog);
        bump(&self.critical, critical);
        if std::str::from_utf8(path.as_bytes()).is_err() {
            bump(&self.non_utf8, true);
            bump(&self.non_utf8_match, catalog || critical);
        }
    }

    fn assert_reached(&self) {
        assert!(self.catalog.get() > 100, "{}", self.catalog.get());
        assert!(self.critical.get() > 10, "{}", self.critical.get());
        assert!(self.non_utf8.get() > 0, "{}", self.non_utf8.get());
        assert!(
            self.non_utf8_match.get() > 0,
            "{}",
            self.non_utf8_match.get()
        );
    }
}

fn check(db: &Db, paths: &[RepoPath], coverage: &Coverage) -> Result<(), TestCaseError> {
    let lookup = DbLookup::new(db);
    for path in paths {
        let expected_catalog = reference_catalog(db, path);
        prop_assert_eq!(
            lookup.is_catalog_location(path),
            expected_catalog,
            "catalog location for {:?}",
            path
        );
        for include_recursive in [false, true] {
            prop_assert_eq!(
                lookup.unanalyzed_severity_for_location(path, include_recursive),
                reference_severity(db, path, include_recursive),
                "severity for {:?} (recursive={})",
                path,
                include_recursive
            );
        }
        coverage.record(db, path);
    }
    Ok(())
}

fn runner() -> TestRunner {
    TestRunner::new(ProptestConfig {
        cases: CASES,
        failure_persistence: None,
        ..ProptestConfig::default()
    })
}

#[test]
fn location_lookup_equals_full_scan_on_generated_databases() {
    let coverage = Coverage::default();
    let specs = prop::collection::vec(
        (
            prop::collection::btree_set(location_patterns(), 1..3),
            any::<bool>(),
        ),
        1..5,
    );
    let result = runner().run(&(specs, query_paths()), |(specs, extra_queries)| {
        let files: Vec<(String, String)> = specs
            .iter()
            .enumerate()
            .map(|(n, (paths, case_sensitive))| {
                let id = if n % 2 == 0 {
                    format!("ide.test.critical-{n}")
                } else {
                    format!("ide.test.high-{n}")
                };
                (
                    format!("ide/{id}.toml"),
                    entry_toml(&id, paths, *case_sensitive),
                )
            })
            .collect();
        let borrowed: Vec<(&str, &str)> = files
            .iter()
            .map(|(p, t)| (p.as_str(), t.as_str()))
            .collect();
        let db = Db::from_files(&borrowed).expect("generated db is valid");
        let mut paths: Vec<RepoPath> = extra_queries
            .iter()
            .filter_map(|p| RepoPath::new(p.as_bytes().to_vec()).ok())
            .collect();
        for entry in db.entries() {
            for pattern in &entry.paths {
                paths.extend(concrete_prefixes(pattern));
            }
        }
        paths.extend(non_utf8_paths());
        check(&db, &paths, &coverage)
    });
    if let Err(error) = result {
        panic!("{error}");
    }
    coverage.assert_reached();
}

#[test]
fn location_lookup_equals_full_scan_on_embedded_database() {
    let db = Db::embedded().expect("embedded db");
    let mut paths: Vec<RepoPath> = [
        &b"a"[..],
        b".vscode",
        b".husky",
        b"sub/.vscode",
        b"sub/package.json",
        b".vscode/tasks.json",
        b"sub/.envrc",
        b"a/build.rs",
    ]
    .into_iter()
    .filter_map(|raw| RepoPath::new(raw.to_vec()).ok())
    .collect();
    paths.extend(non_utf8_paths());
    for entry in db.entries() {
        for pattern in &entry.paths {
            paths.extend(concrete_prefixes(pattern));
        }
    }
    let coverage = Coverage::default();
    if let Err(error) = check(db, &paths, &coverage) {
        panic!("{error}");
    }
    coverage.assert_reached();
}
