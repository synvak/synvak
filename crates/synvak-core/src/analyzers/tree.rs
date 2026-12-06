//! Single-tree deterministic analyzer connecting git walks, symlinks, parsers, and `synvak-db`.

use std::collections::{BTreeMap, BTreeSet};

use synvak_db::Db;
use synvak_db::schema::{Entry, Format, Matcher};

use super::glob::matches_glob;
use super::matcher::matches_json;
use super::signals::{
    SVK_CASE_COLLISION, SVK_DUPLICATE_KEY, SVK_SENSITIVE_FILENAME, SVK_SUSPICIOUS_MODE,
    SVK_SYMLINK_ANOMALY, SVK_UNANALYZED_FILE, SVK_UNANALYZED_TREE_ENTRY, entry_finding,
    is_sensitive_filename, located_finding, simple_finding,
};
use super::snapshot::TreeSnapshot;
use crate::error::EngineError;
use crate::escape::EscapedText;
use crate::finding::{Finding, Severity};
use crate::git::{Blob, EntryKind, Resolution, Skipped, TreeIndex, TreeStore, WalkEntry};
use crate::parsers::{JsonMode, parse_json};
use crate::path::RepoPath;

/// Maximum byte size for Tier 1 configuration files (ADR-0008 §2: 1 MiB).
pub const MAX_CONFIG_BYTES: u64 = 1_048_576;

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
    let walk_res = &snapshot.walk;
    let index = &snapshot.index;

    let mut findings = BTreeSet::new();
    for skipped in &walk_res.skipped {
        findings.insert(skipped_finding(skipped)?);
    }
    record_case_collisions(&walk_res.entries, &mut findings);

    let by_path: BTreeMap<&RepoPath, &WalkEntry<S::Id>> =
        walk_res.entries.iter().map(|e| (&e.path, e)).collect();

    for entry in &walk_res.entries {
        if let EntryKind::Unknown(_) = entry.kind {
            findings.insert(simple_finding(
                Severity::High,
                SVK_SUSPICIOUS_MODE,
                entry.path.clone(),
                "unexpected git file mode",
            ));
        }
        if is_sensitive_filename(entry.path.file_name()) {
            findings.insert(simple_finding(
                Severity::Medium,
                SVK_SENSITIVE_FILENAME,
                entry.path.clone(),
                "sensitive or credential filename present",
            ));
        }

        let matched = matching_entries(db, &entry.path);
        match entry.kind {
            EntryKind::Symlink => {
                analyze_symlink(store, db, index, &by_path, entry, &matched, &mut findings)?;
            }
            EntryKind::Regular | EntryKind::Executable if !matched.is_empty() => {
                if entry.kind == EntryKind::Executable && has_config_format(&matched) {
                    findings.insert(simple_finding(
                        Severity::Medium,
                        SVK_SUSPICIOUS_MODE,
                        entry.path.clone(),
                        "executable mode on configuration file",
                    ));
                }
                analyze_blob(store, &entry.id, &entry.path, &matched, &mut findings)?;
            }
            EntryKind::Regular
            | EntryKind::Executable
            | EntryKind::Gitlink
            | EntryKind::Unknown(_) => {}
        }
    }

    Ok(TreeAnalysis {
        findings,
        files_scanned: u64::try_from(walk_res.entries.len()).unwrap_or(u64::MAX),
        files_skipped: u64::try_from(walk_res.skipped.len()).unwrap_or(u64::MAX),
    })
}

fn analyze_symlink<S: TreeStore>(
    store: &S,
    db: &Db,
    index: &TreeIndex,
    by_path: &BTreeMap<&RepoPath, &WalkEntry<S::Id>>,
    entry: &WalkEntry<S::Id>,
    matched_at_link: &[&Entry],
    findings: &mut BTreeSet<Finding>,
) -> Result<(), EngineError> {
    match index.resolve(&entry.path) {
        Resolution::Outside
        | Resolution::InvalidTarget
        | Resolution::TooManyHops
        | Resolution::Unanalyzed => {
            findings.insert(simple_finding(
                Severity::High,
                SVK_SYMLINK_ANOMALY,
                entry.path.clone(),
                "symlink resolution anomaly",
            ));
        }
        Resolution::Dangling if !matched_at_link.is_empty() => {
            findings.insert(simple_finding(
                Severity::High,
                SVK_SYMLINK_ANOMALY,
                entry.path.clone(),
                "dangling symlink at catalog path",
            ));
        }
        Resolution::Path(target_path) if !matched_at_link.is_empty() => {
            if let Some(target) = by_path.get(&target_path)
                && matches!(target.kind, EntryKind::Regular | EntryKind::Executable)
            {
                analyze_blob(store, &target.id, &entry.path, matched_at_link, findings)?;
            }
        }
        Resolution::Path(target_dir) if !by_path.contains_key(&target_dir) => {
            // Directory symlink (X6): project entries under `target_dir/` onto `entry.path/`.
            let mut prefix = target_dir.as_bytes().to_vec();
            prefix.push(b'/');
            for (sub_path, sub_entry) in by_path {
                if let Some(rest) = sub_path.as_bytes().strip_prefix(prefix.as_slice())
                    && matches!(sub_entry.kind, EntryKind::Regular | EntryKind::Executable)
                {
                    let mut vbytes = entry.path.as_bytes().to_vec();
                    vbytes.push(b'/');
                    vbytes.extend_from_slice(rest);
                    if let Ok(vpath) = RepoPath::new(vbytes) {
                        let matched = matching_entries(db, &vpath);
                        if !matched.is_empty() {
                            analyze_blob(store, &sub_entry.id, &vpath, &matched, findings)?;
                        }
                    }
                }
            }
        }
        Resolution::Dangling | Resolution::Path(_) | Resolution::Root => {}
    }
    Ok(())
}

fn analyze_blob<S: TreeStore>(
    store: &S,
    id: &S::Id,
    report_path: &RepoPath,
    matched: &[&Entry],
    findings: &mut BTreeSet<Finding>,
) -> Result<(), EngineError> {
    let Blob::Full(bytes) = store.read_blob(id, MAX_CONFIG_BYTES)? else {
        findings.insert(simple_finding(
            Severity::High,
            SVK_UNANALYZED_FILE,
            report_path.clone(),
            "tier-1 file exceeds size budget",
        ));
        return Ok(());
    };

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
        match parse_json(&bytes, mode) {
            Ok(doc) => {
                for dup in &doc.duplicates {
                    findings.insert(located_finding(
                        Severity::High,
                        SVK_DUPLICATE_KEY,
                        report_path.clone(),
                        Some(dup.duplicate_span.line),
                        Some(dup.duplicate_span.column),
                        "duplicate JSON object key",
                        Some(EscapedText::from_untrusted(dup.key.as_bytes())),
                    ));
                }
                for db_entry in json_entries {
                    if db_entry.matchers.iter().any(|m| matches_json(m, &doc.root)) {
                        findings.insert(entry_finding(db_entry, report_path.clone()));
                    }
                }
            }
            Err(err) => {
                findings.insert(located_finding(
                    Severity::High,
                    SVK_UNANALYZED_FILE,
                    report_path.clone(),
                    Some(err.span.line),
                    Some(err.span.column),
                    "tier-1 JSON/JSONC parse failure",
                    None,
                ));
            }
        }
    }

    for db_entry in matched {
        if !matches!(db_entry.format, Format::Json | Format::Jsonc)
            && db_entry
                .matchers
                .iter()
                .any(|m| matches!(m, Matcher::FilePresence {}))
        {
            findings.insert(entry_finding(db_entry, report_path.clone()));
        }
    }

    Ok(())
}

pub(crate) fn matching_entries<'a>(db: &'a Db, path: &RepoPath) -> Vec<&'a Entry> {
    db.entries()
        .iter()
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

fn record_case_collisions<Id>(entries: &[WalkEntry<Id>], findings: &mut BTreeSet<Finding>) {
    let mut buckets: BTreeMap<Vec<u8>, Vec<&RepoPath>> = BTreeMap::new();
    for entry in entries {
        let lower: Vec<u8> = entry
            .path
            .as_bytes()
            .iter()
            .map(u8::to_ascii_lowercase)
            .collect();
        buckets.entry(lower).or_default().push(&entry.path);
    }
    for paths in buckets.values() {
        if paths.len() >= 2 {
            for path in paths {
                findings.insert(simple_finding(
                    Severity::High,
                    SVK_CASE_COLLISION,
                    (*path).clone(),
                    "ASCII case collision with another repository path",
                ));
            }
        }
    }
}

fn skipped_finding(skipped: &Skipped) -> Result<Finding, EngineError> {
    let path = match RepoPath::new(skipped.path.clone()) {
        Ok(p) => p,
        Err(_) => RepoPath::new(b"<invalid-path>".to_vec())?,
    };
    Ok(located_finding(
        Severity::High,
        SVK_UNANALYZED_TREE_ENTRY,
        path,
        None,
        None,
        "git tree entry skipped during walk",
        Some(EscapedText::from_untrusted(&skipped.path)),
    ))
}
