//! Symlink resolution and projected virtual-path analysis (X6, ADR-0007 §1.3, ADR-0008 §5).

use std::collections::BTreeMap;

use synvak_db::Db;
use synvak_db::schema::Entry;

use super::analyze_blob;
use crate::analyzers::budget::{FindingSink, JsonCache};
use crate::analyzers::signals::{SVK_SYMLINK_ANOMALY, SVK_UNANALYZED_FILE, simple_finding};
use crate::analyzers::snapshot::TreeSnapshot;
use crate::error::EngineError;
use crate::finding::Severity;
use crate::git::{EntryKind, Resolution, TreeIndex, TreeStore, WalkEntry};

#[allow(clippy::too_many_arguments)]
pub(super) fn analyze_symlink<S: TreeStore>(
    store: &S,
    index: &TreeIndex,
    by_path: &BTreeMap<&[u8], &WalkEntry<S::Id>>,
    entry: &WalkEntry<S::Id>,
    matched_at_link: &[&Entry],
    cache: &mut JsonCache<S::Id>,
    findings: &mut FindingSink,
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
        Resolution::Root if !matched_at_link.is_empty() => {
            findings.insert(simple_finding(
                Severity::High,
                SVK_SYMLINK_ANOMALY,
                entry.path.clone(),
                "symlink at catalog path resolves to non-file target",
            ));
        }
        Resolution::Path(target_path) if !matched_at_link.is_empty() => {
            if let Some(target) = by_path.get(target_path.as_bytes())
                && matches!(target.kind, EntryKind::Regular | EntryKind::Executable)
            {
                analyze_blob(
                    store,
                    &target.id,
                    &entry.path,
                    matched_at_link,
                    cache,
                    findings,
                )?;
            } else {
                findings.insert(simple_finding(
                    Severity::High,
                    SVK_SYMLINK_ANOMALY,
                    entry.path.clone(),
                    "symlink at catalog path resolves to non-file target",
                ));
            }
        }
        Resolution::Dangling | Resolution::Path(_) | Resolution::Root => {}
    }
    Ok(())
}

/// Analyzes every catalog-matching virtual path projected through directory
/// symlinks and emits `SVK9002` for any link whose projection exceeded budgets.
pub(super) fn analyze_projected_catalog<S: TreeStore>(
    store: &S,
    snapshot: &TreeSnapshot<S::Id>,
    db: &Db,
    by_path: &BTreeMap<&[u8], &WalkEntry<S::Id>>,
    cache: &mut JsonCache<S::Id>,
    findings: &mut FindingSink,
) -> Result<(), EngineError> {
    let projected = snapshot.project_catalog_paths(db);
    for link_path in projected.budget_exceeded {
        findings.insert(simple_finding(
            Severity::High,
            SVK_UNANALYZED_FILE,
            link_path,
            "directory symlink projection exceeds analysis budget",
        ));
    }
    for item in projected.paths {
        if findings.is_truncated() {
            break;
        }
        match snapshot.index.resolve(&item.virtual_path) {
            Resolution::Path(real) => {
                if let Some(target) = by_path.get(real.as_bytes())
                    && matches!(target.kind, EntryKind::Regular | EntryKind::Executable)
                {
                    analyze_blob(
                        store,
                        &target.id,
                        &item.virtual_path,
                        &item.matched,
                        cache,
                        findings,
                    )?;
                } else {
                    findings.insert(simple_finding(
                        Severity::High,
                        SVK_SYMLINK_ANOMALY,
                        item.virtual_path,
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
                    item.virtual_path,
                    "projected symlink at catalog path failed resolution",
                ));
            }
        }
    }
    Ok(())
}
