//! Single-tree deterministic analyzer connecting git walks, symlinks, parsers, and `synvak-db`.

mod collisions;
pub(crate) mod gitlink;
#[cfg(test)]
mod lookup_tests;
mod symlink;

use std::collections::{BTreeMap, BTreeSet};

use synvak_db::Db;
use synvak_db::schema::{Entry, Format, Matcher};

use self::collisions::record_case_collisions;
use self::gitlink::unanalyzed_severity_for_location;
use self::symlink::{analyze_projected_catalog, analyze_symlink};
use super::budget::{CachedJson, FindingSink, JsonCache, MAX_DUPLICATE_KEYS_PER_FILE};
use super::glob::matches_glob;
use super::heuristics::{PemCache, sensitive_filename_finding_cached};
use super::signals::{
    SVK_CASE_COLLISION, SVK_DUPLICATE_KEY, SVK_SENSITIVE_FILENAME, SVK_SUSPICIOUS_MODE,
    SVK_UNANALYZED_FILE, SVK_UNANALYZED_TREE_ENTRY, entry_finding, located_finding, simple_finding,
    unanalyzed_severity_for,
};
use super::snapshot::TreeSnapshot;
use crate::error::EngineError;
use crate::escape::EscapedText;
use crate::finding::{Finding, Severity};
use crate::git::{EntryKind, ResolveBudget, Skipped, TreeStore, WalkEntry};
use crate::parsers::JsonMode;
use crate::path::RepoPath;

/// Maximum byte size for Tier 1 configuration files (ADR-0008 §2: 1 MiB).
pub const MAX_CONFIG_BYTES: u64 = 1_048_576;

/// Maximum total virtual paths projected through directory symlinks per tree
/// analysis before failing closed with `SVK9002` (ADR-0007 §2, ADR-0008 §5).
pub const MAX_PROJECTED_SYMLINK_PATHS: usize = 50_000;

/// Result of analyzing one git tree snapshot.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TreeAnalysis {
    /// Deterministic, sorted, deduplicated findings.
    pub findings: BTreeSet<Finding>,
    /// Number of walked entries inspected.
    pub files_scanned: u64,
    /// Number of tree entries skipped during the walk.
    pub files_skipped: u64,
}

/// Analyzes a single git tree `root` (`None` for an empty tree) against `db`.
///
/// # Errors
///
/// Returns [`EngineError`] if reading trees or blobs from `store` fails or
/// exceeds tree-level budgets.
pub fn analyze_tree<S: TreeStore>(
    store: &S,
    root: Option<&S::Id>,
    db: &Db,
) -> Result<TreeAnalysis, EngineError> {
    analyze_snapshot(store, &TreeSnapshot::read(store, root)?, db)
}

/// Analyzes an already walked and indexed tree against `db`.
///
/// # Errors
///
/// Returns [`EngineError`] if reading blobs from `store` fails.
pub fn analyze_snapshot<S: TreeStore>(
    store: &S,
    snapshot: &TreeSnapshot<S::Id>,
    db: &Db,
) -> Result<TreeAnalysis, EngineError> {
    let mut cache = JsonCache::new();
    let mut resolve_budget = ResolveBudget::new();
    analyze_snapshot_with_cache(store, snapshot, db, &mut cache, &mut resolve_budget)
}

/// Same as [`analyze_snapshot`], sharing `cache` and `resolve_budget` across passes.
pub(crate) fn analyze_snapshot_with_cache<S: TreeStore>(
    store: &S,
    snapshot: &TreeSnapshot<S::Id>,
    db: &Db,
    cache: &mut JsonCache<S::Id>,
    resolve_budget: &mut ResolveBudget,
) -> Result<TreeAnalysis, EngineError> {
    let walk_res = &snapshot.walk;
    let index = &snapshot.index;

    let mut findings = FindingSink::new();
    let by_path: BTreeMap<&[u8], &WalkEntry<S::Id>> = walk_res
        .entries
        .iter()
        .map(|e| (e.path.as_bytes(), e))
        .collect();

    // Tier 1 first (ADR-0008 §2.1): autorun configs, symlinks, and unknown modes
    // are always analyzed before Tier 2 heuristics so floods cannot starve them.
    // Never break on `findings.is_truncated()` here: `FindingSink` evicts lower-
    // priority entries so later `SVK1001` or `Critical` configs still win.
    for entry in &walk_res.entries {
        if let EntryKind::Unknown(_) = entry.kind {
            findings.insert(simple_finding(
                Severity::High,
                SVK_SUSPICIOUS_MODE,
                entry.path.clone(),
                "unexpected git file mode",
            ));
        }

        let matched = matching_entries(db, &entry.path);
        match entry.kind {
            EntryKind::Symlink => {
                analyze_symlink(
                    store,
                    index,
                    db,
                    &by_path,
                    entry,
                    &matched,
                    cache,
                    resolve_budget,
                    &mut findings,
                )?;
            }
            // Legacy `100664`-style modes are checked out as files: analyze them too.
            kind if kind.is_checkout_file() && !matched.is_empty() => {
                if entry.kind == EntryKind::Executable && has_config_format(&matched) {
                    findings.insert(simple_finding(
                        Severity::Medium,
                        SVK_SUSPICIOUS_MODE,
                        entry.path.clone(),
                        "executable mode on configuration file",
                    ));
                }
                analyze_blob(
                    store,
                    &entry.id,
                    &entry.path,
                    &matched,
                    cache,
                    &mut findings,
                )?;
            }
            _ => {}
        }
    }
    analyze_projected_catalog(
        store,
        snapshot,
        db,
        &by_path,
        cache,
        resolve_budget,
        &mut findings,
    )?;
    gitlink::flag_catalog_gitlinks(snapshot, db, &by_path, resolve_budget, &mut findings);

    for skipped in &walk_res.skipped {
        findings.insert(skipped_finding(db, skipped)?);
    }
    let mut pem_cache = PemCache::new();
    for entry in &walk_res.entries {
        if findings.is_truncated() && !findings.can_accept(Severity::High, SVK_SENSITIVE_FILENAME) {
            break;
        }
        if let Some(finding) = sensitive_filename_finding_cached(store, entry, &mut pem_cache)? {
            findings.insert(finding);
        }
    }
    if !findings.is_truncated() || findings.can_accept(Severity::High, SVK_CASE_COLLISION) {
        record_case_collisions(&walk_res.entries, index, &mut findings);
    }

    Ok(TreeAnalysis {
        findings: findings.finish()?,
        files_scanned: u64::try_from(walk_res.entries.len()).unwrap_or(u64::MAX),
        files_skipped: u64::try_from(walk_res.skipped.len()).unwrap_or(u64::MAX),
    })
}

fn analyze_blob<S: TreeStore>(
    store: &S,
    id: &S::Id,
    report_path: &RepoPath,
    matched: &[&Entry],
    cache: &mut JsonCache<S::Id>,
    findings: &mut FindingSink,
) -> Result<(), EngineError> {
    let unanalyzed_sev = unanalyzed_severity_for(matched);
    let json_entries: Vec<&Entry> = matched
        .iter()
        .copied()
        .filter(|e| matches!(e.format, Format::Json | Format::Jsonc))
        .collect();

    if !json_entries.is_empty() {
        let mode = if json_entries.iter().any(|e| e.format == Format::Jsonc) {
            JsonMode::Jsonc
        } else {
            JsonMode::Json
        };
        match cache.get_or_parse(store, id, mode)? {
            CachedJson::Parsed(doc) => {
                for dup in doc.duplicates.iter().take(MAX_DUPLICATE_KEYS_PER_FILE) {
                    if findings.is_truncated()
                        && !findings.can_accept(Severity::High, SVK_DUPLICATE_KEY)
                    {
                        break;
                    }
                    // `doc.duplicates` is strictly ordered by `(line, column)`,
                    // so once one key fails to enter the sink, later ones on
                    // the same path cannot outrank it either.
                    if !findings.insert(located_finding(
                        Severity::High,
                        SVK_DUPLICATE_KEY,
                        report_path.clone(),
                        Some(dup.duplicate_span.line),
                        Some(dup.duplicate_span.column),
                        "duplicate JSON object key",
                        Some(EscapedText::from_untrusted_snippet(dup.key.as_bytes())),
                    )) {
                        break;
                    }
                }
                if doc.duplicates.len() > MAX_DUPLICATE_KEYS_PER_FILE {
                    findings.insert(simple_finding(
                        unanalyzed_sev,
                        SVK_UNANALYZED_FILE,
                        report_path.clone(),
                        "duplicate JSON keys exceed per-file reporting budget",
                    ));
                }
                for db_entry in json_entries {
                    if cache.matches_entry(id, mode, db_entry, &doc.root) {
                        findings.insert(entry_finding(db_entry, report_path.clone()));
                    }
                }
            }
            CachedJson::ParseError { line, column } => {
                findings.insert(located_finding(
                    unanalyzed_sev,
                    SVK_UNANALYZED_FILE,
                    report_path.clone(),
                    Some(line),
                    Some(column),
                    "tier-1 JSON/JSONC parse failure",
                    None,
                ));
            }
            CachedJson::TooLarge => {
                findings.insert(simple_finding(
                    unanalyzed_sev,
                    SVK_UNANALYZED_FILE,
                    report_path.clone(),
                    "tier-1 file exceeds size budget",
                ));
                return Ok(());
            }
            CachedJson::BudgetExceeded => {
                findings.insert(simple_finding(
                    unanalyzed_sev,
                    SVK_UNANALYZED_FILE,
                    report_path.clone(),
                    "tier-1 JSON/JSONC parse byte budget exceeded",
                ));
                return Ok(());
            }
        }
    }

    let presence_entries: Vec<&Entry> = matched
        .iter()
        .copied()
        .filter(|e| {
            !matches!(e.format, Format::Json | Format::Jsonc)
                && e.matchers
                    .iter()
                    .any(|m| matches!(m, Matcher::FilePresence {}))
        })
        .collect();
    if !presence_entries.is_empty() {
        if store.blob_size(id)? > MAX_CONFIG_BYTES {
            findings.insert(simple_finding(
                unanalyzed_sev,
                SVK_UNANALYZED_FILE,
                report_path.clone(),
                "tier-1 file exceeds size budget",
            ));
            return Ok(());
        }
        for db_entry in presence_entries {
            findings.insert(entry_finding(db_entry, report_path.clone()));
        }
    }

    Ok(())
}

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

fn has_config_format(entries: &[&Entry]) -> bool {
    entries.iter().any(|e| {
        matches!(
            e.format,
            Format::Json | Format::Jsonc | Format::Yaml | Format::Toml | Format::Ini
        )
    })
}

fn skipped_finding(db: &Db, skipped: &Skipped) -> Result<Finding, EngineError> {
    let (path, severity) = match RepoPath::new(skipped.path.clone()) {
        Ok(p) => {
            let sev = unanalyzed_severity_for_location(db, &p, true);
            (p, sev)
        }
        Err(_) => (RepoPath::new(b"<invalid-path>".to_vec())?, Severity::High),
    };
    Ok(located_finding(
        severity,
        SVK_UNANALYZED_TREE_ENTRY,
        path,
        None,
        None,
        "git tree entry skipped during walk",
        Some(EscapedText::from_untrusted_snippet(&skipped.path)),
    ))
}
