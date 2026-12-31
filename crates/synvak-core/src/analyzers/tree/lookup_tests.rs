//! Differential property tests: indexed [`matching_entries`] against a full scan.

use std::cell::Cell;
use std::collections::BTreeSet;

use proptest::prelude::*;
use proptest::test_runner::TestRunner;
use synvak_db::Db;

use super::lookup::matching_entries;
use crate::analyzers::glob::matches_glob;
use crate::path::RepoPath;

const CASES: u32 = 512;
const PATHS_PER_CASE: usize = 24;

const DIRS: &[&str] = &["a", "A", ".vscode", "Sub", "é"];
const DIR_PATTERNS: &[&str] = &["**", "a", "A", ".vscode", "Sub", "é", "*", "s*", "*b"];
const FILE_PATTERNS: &[&str] = &[
    "a",
    "tasks.json",
    "Tasks.JSON",
    ".envrc",
    ".ENVRC",
    "é.json",
    "É.json",
    "*",
    "*.json",
    "*.CODE-workspace",
    "a*",
    ".env*",
];

/// How to derive one path from a pattern (or from nothing) of a database.
#[derive(Clone, Debug)]
struct Recipe {
    pattern: prop::sample::Index,
    random: Vec<usize>,
    star_fill: Vec<u8>,
    globstar: Vec<usize>,
    prefix: Option<usize>,
    case_flips: u64,
    corrupt: Option<(prop::sample::Index, u8)>,
}

fn recipe() -> impl Strategy<Value = Recipe> {
    (
        any::<prop::sample::Index>(),
        prop_oneof![
            4 => Just(Vec::new()),
            1 => prop::collection::vec(0..DIRS.len(), 1..4),
        ],
        "[abx.]{0,3}".prop_map(String::into_bytes),
        prop::collection::vec(0..DIRS.len(), 0..3),
        prop::option::weighted(0.15, 0..DIRS.len()),
        prop_oneof![Just(0u64), any::<u64>()],
        prop::option::weighted(0.15, (any::<prop::sample::Index>(), 0x80u8..=0xff)),
    )
        .prop_map(
            |(pattern, random, star_fill, globstar, prefix, case_flips, corrupt)| Recipe {
                pattern,
                random,
                star_fill,
                globstar,
                prefix,
                case_flips,
                corrupt,
            },
        )
}

fn recipes() -> impl Strategy<Value = Vec<Recipe>> {
    prop::collection::vec(recipe(), PATHS_PER_CASE)
}

/// Builds a path that usually matches the chosen pattern, then perturbs it.
fn path_from(db: &Db, recipe: &Recipe) -> Option<RepoPath> {
    let patterns: Vec<&String> = db.entries().iter().flat_map(|e| &e.paths).collect();
    let mut segments: Vec<Vec<u8>> = Vec::new();
    if let Some(dir) = recipe.prefix {
        segments.push(DIRS[dir].into());
    }
    if !recipe.random.is_empty() || patterns.is_empty() {
        segments.extend(recipe.random.iter().map(|&d| DIRS[d].into()));
        segments.push(b"other".to_vec());
    } else {
        for part in recipe.pattern.get(&patterns).split('/') {
            if part == "**" {
                segments.extend(recipe.globstar.iter().map(|&d| DIRS[d].into()));
                continue;
            }
            let pieces: Vec<&[u8]> = part.as_bytes().split(|&b| b == b'*').collect();
            let segment = pieces.join(recipe.star_fill.as_slice());
            segments.push(if segment.is_empty() {
                b"x".to_vec()
            } else {
                segment
            });
        }
    }
    let mut raw = segments.join(&b'/');
    for (at, byte) in raw.iter_mut().enumerate() {
        if byte.is_ascii_alphabetic() && recipe.case_flips & (1 << (at % 64)) != 0 {
            *byte ^= 0x20;
        }
    }
    if let Some((at, byte)) = &recipe.corrupt
        && !raw.is_empty()
    {
        let at = at.index(raw.len());
        if raw[at] != b'/' {
            raw[at] = *byte;
        }
    }
    // A `star_fill` of dots can produce `.` or `..` segments; skip those.
    RepoPath::new(raw).ok()
}

#[derive(Clone, Debug)]
struct EntrySpec {
    paths: BTreeSet<String>,
    case_sensitive: bool,
}

fn pattern() -> impl Strategy<Value = String> {
    (
        prop::collection::vec(prop::sample::select(DIR_PATTERNS), 0..3),
        prop::sample::select(FILE_PATTERNS),
    )
        .prop_map(|(mut segments, file)| {
            segments.push(file);
            segments.join("/")
        })
}

fn database() -> impl Strategy<Value = Db> {
    let entry = (prop::collection::btree_set(pattern(), 1..5), any::<bool>()).prop_map(
        |(paths, case_sensitive)| EntrySpec {
            paths,
            case_sensitive,
        },
    );
    prop::collection::vec(entry, 0..9).prop_map(|specs| build(&specs))
}

fn build(specs: &[EntrySpec]) -> Db {
    let files: Vec<(String, String)> = specs
        .iter()
        .enumerate()
        .map(|(n, spec)| {
            let paths: Vec<String> = spec.paths.iter().map(|p| format!("'{p}'")).collect();
            let text = format!(
                r#"
id = "ide.test.e{n}"
status = "active"
title = "T"
description = "D"
format = "text"
execution_context = "host"
platforms = ["linux"]
paths = [{}]
case_sensitive = {}

[[tools]]
name = "t"
trigger = "auto"
gate = "none"

[[evidence]]
url = "https://example.com/doc"
kind = "official_doc"
checked_at = "2026-12-04"
"#,
                paths.join(", "),
                spec.case_sensitive
            );
            (format!("ide/ide.test.e{n}.toml"), text)
        })
        .collect();
    let borrowed: Vec<(&str, &str)> = files
        .iter()
        .map(|(p, t)| (p.as_str(), t.as_str()))
        .collect();
    Db::from_files(&borrowed).expect("generated db is valid")
}

/// The pre-index implementation, kept as the reference.
fn full_scan<'a>(db: &'a Db, path: &RepoPath) -> Vec<&'a str> {
    db.entries()
        .iter()
        .filter(|entry| {
            entry
                .paths
                .iter()
                .any(|pat| matches_glob(pat, path, entry.case_sensitive))
        })
        .map(|entry| entry.id.as_str())
        .collect()
}

fn indexed<'a>(db: &'a Db, path: &RepoPath) -> Vec<&'a str> {
    matching_entries(db, path)
        .into_iter()
        .map(|entry| entry.id.as_str())
        .collect()
}

/// Counters proving the generated inputs reach the interesting situations.
#[derive(Default)]
struct Coverage {
    matched: Cell<u32>,
    several: Cell<u32>,
    folded: Cell<u32>,
    non_utf8: Cell<u32>,
}

impl Coverage {
    fn record(&self, db: &Db, path: &RepoPath, expected: &[&str]) {
        let bump = |counter: &Cell<u32>, hit: bool| counter.set(counter.get() + u32::from(hit));
        bump(&self.matched, !expected.is_empty());
        bump(&self.several, expected.len() > 1);
        // A match that an exact-case comparison would have missed.
        bump(
            &self.folded,
            db.entries().iter().any(|e| {
                expected.contains(&e.id.as_str())
                    && !e.paths.iter().any(|p| matches_glob(p, path, true))
            }),
        );
        bump(
            &self.non_utf8,
            !expected.is_empty() && std::str::from_utf8(path.as_bytes()).is_err(),
        );
    }

    fn assert_reached(&self, minimum: u32) {
        assert!(self.matched.get() > minimum * 8, "{}", self.matched.get());
        assert!(self.several.get() > minimum, "{}", self.several.get());
        assert!(self.folded.get() > minimum, "{}", self.folded.get());
        assert!(self.non_utf8.get() > minimum / 4, "{}", self.non_utf8.get());
    }
}

fn runner() -> TestRunner {
    TestRunner::new(ProptestConfig {
        cases: CASES,
        failure_persistence: None,
        ..ProptestConfig::default()
    })
}

fn check(db: &Db, recipes: &[Recipe], coverage: &Coverage) -> Result<(), TestCaseError> {
    for path in recipes.iter().filter_map(|r| path_from(db, r)) {
        let expected = full_scan(db, &path);
        prop_assert_eq!(indexed(db, &path), expected.clone(), "path {:?}", path);
        coverage.record(db, &path, &expected);
    }
    Ok(())
}

#[test]
fn index_equals_full_scan_on_generated_databases() {
    let coverage = Coverage::default();
    let result = runner().run(&(database(), recipes()), |(db, recipes)| {
        check(&db, &recipes, &coverage)
    });
    if let Err(error) = result {
        panic!("{error}");
    }
    coverage.assert_reached(100);
}

#[test]
fn index_equals_full_scan_on_the_embedded_database() {
    let db = Db::embedded().expect("embedded db");
    let coverage = Coverage::default();
    let result = runner().run(&recipes(), |recipes| check(db, &recipes, &coverage));
    if let Err(error) = result {
        panic!("{error}");
    }
    assert!(coverage.matched.get() > CASES, "{}", coverage.matched.get());
    assert!(coverage.folded.get() > 100, "{}", coverage.folded.get());
}
