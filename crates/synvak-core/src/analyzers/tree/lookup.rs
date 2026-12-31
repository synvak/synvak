//! Indexed database lookups for full paths and directory-location coverage.

use std::borrow::Cow;
use std::collections::BTreeMap;

use synvak_db::Db;
use synvak_db::schema::Entry;

use crate::analyzers::glob::matches_glob;
use crate::analyzers::signals::entry_severity;
use crate::finding::Severity;
use crate::path::RepoPath;

/// Path and location lookups over one loaded database.
pub(crate) struct DbLookup<'a> {
    db: &'a Db,
    /// Derived coverage globs and full path globs keyed by ASCII-lowercased
    /// literal last segment.
    by_last: BTreeMap<Vec<u8>, Vec<Candidate<'a>>>,
    /// Derived globs whose last segment contains `*`, always tried.
    wildcard_last: Vec<Candidate<'a>>,
    /// Entries with a pattern starting `**/`; these cover every location when
    /// recursive directories are included.
    recursive_entries: Vec<&'a Entry>,
}

struct Candidate<'a> {
    pattern: Cow<'a, str>,
    entry: &'a Entry,
    /// Only evaluated when recursive directory coverage is requested.
    recursive_only: bool,
}

impl<'a> DbLookup<'a> {
    /// Builds the lookup index once per database use.
    pub(crate) fn new(db: &'a Db) -> Self {
        let mut by_last: BTreeMap<Vec<u8>, Vec<Candidate<'a>>> = BTreeMap::new();
        let mut wildcard_last = Vec::new();
        let mut recursive_entries = Vec::new();
        for entry in db.entries() {
            let mut recursive = false;
            for pattern in &entry.paths {
                if pattern.starts_with("**/") {
                    recursive = true;
                }
                push_candidate(
                    &mut by_last,
                    &mut wildcard_last,
                    Candidate {
                        pattern: Cow::Borrowed(pattern.as_str()),
                        entry,
                        recursive_only: false,
                    },
                );
                let segments: Vec<&str> = pattern.split('/').collect();
                let Some((_, dirs)) = segments.split_last() else {
                    continue;
                };
                for k in 1..=dirs.len() {
                    if dirs[k - 1] == "**" {
                        if k > 1 && dirs[k - 2] != "**" {
                            push_candidate(
                                &mut by_last,
                                &mut wildcard_last,
                                Candidate {
                                    pattern: Cow::Owned(dirs[..k - 1].join("/")),
                                    entry,
                                    recursive_only: true,
                                },
                            );
                        }
                    } else {
                        push_candidate(
                            &mut by_last,
                            &mut wildcard_last,
                            Candidate {
                                pattern: Cow::Owned(dirs[..k].join("/")),
                                entry,
                                recursive_only: false,
                            },
                        );
                    }
                }
            }
            if recursive {
                recursive_entries.push(entry);
            }
        }
        Self {
            db,
            by_last,
            wildcard_last,
            recursive_entries,
        }
    }

    /// Entries whose globs match `path`, in id order.
    pub(crate) fn matching_entries(&self, path: &RepoPath) -> Vec<&'a Entry> {
        matching_entries(self.db, path)
    }

    /// `path` is a catalog path itself or a literal directory prefix of one.
    pub(crate) fn is_catalog_location(&self, path: &RepoPath) -> bool {
        self.covers_location(path, false, |_| true)
    }

    /// Fail-closed severity floor for an unanalyzed path or directory.
    pub(crate) fn unanalyzed_severity_for_location(
        &self,
        path: &RepoPath,
        include_recursive_dir: bool,
    ) -> Severity {
        if self.covers_location(path, include_recursive_dir, |entry| {
            entry_severity(entry) == Severity::Critical
        }) {
            Severity::Critical
        } else {
            Severity::High
        }
    }

    fn covers_location(
        &self,
        path: &RepoPath,
        include_recursive_dir: bool,
        wanted: impl Fn(&Entry) -> bool,
    ) -> bool {
        if include_recursive_dir && self.recursive_entries.iter().any(|entry| wanted(entry)) {
            return true;
        }
        let key = path.file_name().to_ascii_lowercase();
        let candidates = self
            .by_last
            .get(&key)
            .into_iter()
            .flatten()
            .chain(&self.wildcard_last);
        for candidate in candidates {
            if candidate.recursive_only && !include_recursive_dir {
                continue;
            }
            if !wanted(candidate.entry) {
                continue;
            }
            if matches_glob(&candidate.pattern, path, candidate.entry.case_sensitive) {
                return true;
            }
        }
        false
    }
}

fn push_candidate<'a>(
    by_last: &mut BTreeMap<Vec<u8>, Vec<Candidate<'a>>>,
    wildcard_last: &mut Vec<Candidate<'a>>,
    candidate: Candidate<'a>,
) {
    let wildcard = candidate
        .pattern
        .rsplit('/')
        .next()
        .unwrap_or(&candidate.pattern)
        .as_bytes()
        .contains(&b'*');
    if wildcard {
        wildcard_last.push(candidate);
    } else {
        let key = candidate
            .pattern
            .rsplit('/')
            .next()
            .unwrap_or(&candidate.pattern)
            .as_bytes()
            .to_ascii_lowercase();
        by_last.entry(key).or_default().push(candidate);
    }
}

/// Entries whose globs match `path`, using the database file-name lookup.
pub(crate) fn matching_entries<'a>(db: &'a Db, path: &RepoPath) -> Vec<&'a Entry> {
    db.candidates(path.file_name())
        .into_iter()
        .filter(|entry| {
            entry
                .paths
                .iter()
                .any(|pat| matches_glob(pat, path, entry.case_sensitive))
        })
        .collect()
}
