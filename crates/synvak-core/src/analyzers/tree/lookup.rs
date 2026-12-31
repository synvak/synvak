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
    /// Deduplicated coverage globs and full path globs keyed by ASCII-lowercased
    /// literal last segment.
    by_last: BTreeMap<Vec<u8>, Vec<Candidate<'a>>>,
    /// Deduplicated globs whose last segment contains `*`, always tried.
    wildcard_last: Vec<Candidate<'a>>,
    /// Whether any entry has a pattern starting `**/`.
    recursive_any: bool,
    /// Whether a `Critical` entry has a pattern starting `**/`.
    recursive_critical: bool,
}

struct Candidate<'a> {
    pattern: Cow<'a, str>,
    case_sensitive: bool,
    /// Only evaluated when recursive directory coverage is requested.
    recursive_only: bool,
    /// The highest severity among entries sharing this exact glob key was
    /// `Critical`.
    critical: bool,
}

impl<'a> DbLookup<'a> {
    /// Builds the lookup index once per database use.
    pub(crate) fn new(db: &'a Db) -> Self {
        let mut unique: BTreeMap<(Cow<'a, str>, bool, bool), Severity> = BTreeMap::new();
        let mut recursive_any = false;
        let mut recursive_critical = false;
        for entry in db.entries() {
            let severity = entry_severity(entry);
            let mut recursive = false;
            for pattern in &entry.paths {
                if pattern.starts_with("**/") {
                    recursive = true;
                }
                add_candidate(
                    &mut unique,
                    Cow::Borrowed(pattern.as_str()),
                    entry.case_sensitive,
                    false,
                    severity,
                );
                let segments: Vec<&str> = pattern.split('/').collect();
                let Some((_, dirs)) = segments.split_last() else {
                    continue;
                };
                for k in 1..=dirs.len() {
                    if dirs[k - 1] == "**" {
                        if k > 1 && dirs[k - 2] != "**" {
                            add_candidate(
                                &mut unique,
                                Cow::Owned(dirs[..k - 1].join("/")),
                                entry.case_sensitive,
                                true,
                                severity,
                            );
                        }
                    } else {
                        add_candidate(
                            &mut unique,
                            Cow::Owned(dirs[..k].join("/")),
                            entry.case_sensitive,
                            false,
                            severity,
                        );
                    }
                }
            }
            if recursive {
                recursive_any = true;
                recursive_critical |= severity == Severity::Critical;
            }
        }
        let mut by_last: BTreeMap<Vec<u8>, Vec<Candidate<'a>>> = BTreeMap::new();
        let mut wildcard_last = Vec::new();
        for ((pattern, case_sensitive, recursive_only), severity) in unique {
            let last = pattern.rsplit('/').next().unwrap_or(&pattern).as_bytes();
            let wildcard = last.contains(&b'*');
            let bucket = if wildcard {
                Vec::new()
            } else {
                last.to_ascii_lowercase()
            };
            let candidate = Candidate {
                pattern,
                case_sensitive,
                recursive_only,
                critical: severity == Severity::Critical,
            };
            if wildcard {
                wildcard_last.push(candidate);
            } else {
                by_last.entry(bucket).or_default().push(candidate);
            }
        }
        Self {
            db,
            by_last,
            wildcard_last,
            recursive_any,
            recursive_critical,
        }
    }

    /// Entries whose globs match `path`, in id order.
    pub(crate) fn matching_entries(&self, path: &RepoPath) -> Vec<&'a Entry> {
        matching_entries(self.db, path)
    }

    /// `path` is a catalog path itself or a literal directory prefix of one.
    pub(crate) fn is_catalog_location(&self, path: &RepoPath) -> bool {
        self.covers_location(path, false, false)
    }

    /// Fail-closed severity floor for an unanalyzed path or directory.
    pub(crate) fn unanalyzed_severity_for_location(
        &self,
        path: &RepoPath,
        include_recursive_dir: bool,
    ) -> Severity {
        if self.covers_location(path, include_recursive_dir, true) {
            Severity::Critical
        } else {
            Severity::High
        }
    }

    fn covers_location(
        &self,
        path: &RepoPath,
        include_recursive_dir: bool,
        critical_only: bool,
    ) -> bool {
        if include_recursive_dir {
            let recursive_hit = if critical_only {
                self.recursive_critical
            } else {
                self.recursive_any
            };
            if recursive_hit {
                return true;
            }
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
            if critical_only && !candidate.critical {
                continue;
            }
            if matches_glob(&candidate.pattern, path, candidate.case_sensitive) {
                return true;
            }
        }
        false
    }
}

fn add_candidate<'a>(
    unique: &mut BTreeMap<(Cow<'a, str>, bool, bool), Severity>,
    pattern: Cow<'a, str>,
    case_sensitive: bool,
    recursive_only: bool,
    severity: Severity,
) {
    let key = (pattern, case_sensitive, recursive_only);
    if unique.get(&key).is_none_or(|existing| severity > *existing) {
        unique.insert(key, severity);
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
