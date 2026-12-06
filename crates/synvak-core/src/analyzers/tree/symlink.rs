//! Symlink resolution and directory symlink projection (X6, ADR-0007 §1.3).

use std::collections::{BTreeMap, BTreeSet};

use synvak_db::Db;
use synvak_db::schema::Entry;

use super::{analyze_blob, matching_entries};
use crate::analyzers::signals::{SVK_SYMLINK_ANOMALY, simple_finding};
use crate::error::EngineError;
use crate::finding::{Finding, Severity};
use crate::git::{EntryKind, Resolution, TreeIndex, TreeStore, WalkEntry};
use crate::path::RepoPath;

pub(super) fn analyze_symlink<S: TreeStore>(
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
            } else {
                findings.insert(simple_finding(
                    Severity::High,
                    SVK_SYMLINK_ANOMALY,
                    entry.path.clone(),
                    "symlink at catalog path resolves to non-file target",
                ));
            }
        }
        Resolution::Root => {
            // Directory symlink to repo root (e.g. `.vscode -> .`): project all
            // repository entries under `entry.path/`.
            project_dir_symlink(store, db, index, by_path, &entry.path, &[], findings)?;
        }
        Resolution::Path(target_dir) if !by_path.contains_key(&target_dir) => {
            // Directory symlink (X6): project entries under `target_dir/` onto `entry.path/`.
            let mut prefix = target_dir.as_bytes().to_vec();
            prefix.push(b'/');
            project_dir_symlink(store, db, index, by_path, &entry.path, &prefix, findings)?;
        }
        Resolution::Dangling | Resolution::Path(_) => {}
    }
    Ok(())
}

fn project_dir_symlink<S: TreeStore>(
    store: &S,
    db: &Db,
    index: &TreeIndex,
    by_path: &BTreeMap<&RepoPath, &WalkEntry<S::Id>>,
    link_path: &RepoPath,
    target_prefix: &[u8],
    findings: &mut BTreeSet<Finding>,
) -> Result<(), EngineError> {
    for sub_path in by_path.keys() {
        let Some(rest) = sub_path.as_bytes().strip_prefix(target_prefix) else {
            continue;
        };
        let mut vbytes = Vec::with_capacity(link_path.as_bytes().len() + 1 + rest.len());
        vbytes.extend_from_slice(link_path.as_bytes());
        vbytes.push(b'/');
        vbytes.extend_from_slice(rest);
        let Ok(vpath) = RepoPath::new(vbytes) else {
            continue;
        };
        let matched = matching_entries(db, &vpath);
        if matched.is_empty() {
            continue;
        }
        // Resolve the projected virtual path through the symlink index so file
        // symlinks inside the linked directory are followed (or flagged fail-closed).
        match index.resolve(&vpath) {
            Resolution::Path(real) => {
                if let Some(target) = by_path.get(&real)
                    && matches!(target.kind, EntryKind::Regular | EntryKind::Executable)
                {
                    analyze_blob(store, &target.id, &vpath, &matched, findings)?;
                } else {
                    findings.insert(simple_finding(
                        Severity::High,
                        SVK_SYMLINK_ANOMALY,
                        vpath,
                        "projected symlink at catalog path resolves to non-file target",
                    ));
                }
            }
            Resolution::Outside
            | Resolution::InvalidTarget
            | Resolution::TooManyHops
            | Resolution::Unanalyzed
            | Resolution::Dangling
            | Resolution::Root => {
                findings.insert(simple_finding(
                    Severity::High,
                    SVK_SYMLINK_ANOMALY,
                    vpath,
                    "projected symlink at catalog path failed resolution",
                ));
            }
        }
    }
    Ok(())
}
