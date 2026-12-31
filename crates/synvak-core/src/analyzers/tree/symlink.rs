//! Symlink resolution and projected virtual-path analysis (X6, ADR-0007 §1.3, ADR-0008 §5).

use std::collections::BTreeMap;

use synvak_db::schema::Entry;

use super::analyze_blob;
use super::gitlink::unanalyzed_severity_for_location;
use super::lookup::DbLookup;
use crate::analyzers::budget::{FindingSink, JsonCache};
use crate::analyzers::signals::{
    SVK_SYMLINK_ANOMALY, SVK_UNANALYZED_FILE, SVK_UNANALYZED_TREE_ENTRY, simple_finding,
    unanalyzed_severity_for,
};
use crate::analyzers::snapshot::TreeSnapshot;
use crate::error::EngineError;
use crate::finding::Severity;
use crate::git::{Resolution, ResolveBudget, TreeIndex, TreeStore, WalkEntry};
use crate::path::RepoPath;

#[allow(clippy::too_many_arguments)]
pub(super) fn analyze_symlink<S: TreeStore>(
    store: &S,
    index: &TreeIndex,
    lookup: &DbLookup<'_>,
    by_path: &BTreeMap<&[u8], &WalkEntry<S::Id>>,
    entry: &WalkEntry<S::Id>,
    matched_at_link: &[&Entry],
    cache: &mut JsonCache<S::Id>,
    resolve_budget: &mut ResolveBudget,
    findings: &mut FindingSink,
) -> Result<(), EngineError> {
    match index.resolve_with_budget(&entry.path, resolve_budget) {
        Resolution::Outside | Resolution::InvalidTarget | Resolution::TooManyHops => {
            findings.insert(simple_finding(
                unanalyzed_severity_for(matched_at_link),
                SVK_SYMLINK_ANOMALY,
                entry.path.clone(),
                "symlink resolution anomaly",
            ));
        }
        // Budget exhaustion or too-deep targets are unknown, so sticky `SVK9002`.
        Resolution::Unanalyzed => {
            findings.insert(simple_finding(
                unanalyzed_severity_for_location(lookup, &entry.path, true),
                SVK_UNANALYZED_FILE,
                entry.path.clone(),
                "symlink target could not be analyzed within resolution budget",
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
        // Ambiguous folding cannot pick a target: unknown, so sticky `SVK9002`.
        Resolution::CaseAmbiguous => {
            findings.insert(simple_finding(
                unanalyzed_severity_for_location(lookup, &entry.path, true),
                SVK_UNANALYZED_FILE,
                entry.path.clone(),
                "symlink target is ambiguous under ASCII case folding",
            ));
        }
        // Dangling on case-sensitive hosts but live on default macOS/Windows
        // checkouts: flag the link and still analyze what it reaches there.
        Resolution::CaseFolded(target_path) => {
            findings.insert(simple_finding(
                Severity::High,
                SVK_SYMLINK_ANOMALY,
                entry.path.clone(),
                "symlink resolves only on case-insensitive filesystems",
            ));
            if !matched_at_link.is_empty() {
                analyze_link_target(
                    store,
                    by_path,
                    entry,
                    &target_path,
                    matched_at_link,
                    cache,
                    findings,
                )?;
            }
        }
        Resolution::Path(target_path) if !matched_at_link.is_empty() => {
            analyze_link_target(
                store,
                by_path,
                entry,
                &target_path,
                matched_at_link,
                cache,
                findings,
            )?;
        }
        // At catalog locations `flag_catalog_gitlinks` raises sticky `SVK9003`;
        // elsewhere it stays silent like any ordinary submodule.
        Resolution::Dangling
        | Resolution::Path(_)
        | Resolution::Root
        | Resolution::EntersGitlink => {}
    }
    Ok(())
}

/// Analyzes the file a catalog-path link resolves to under the link's path,
/// or flags a non-file target.
#[allow(clippy::too_many_arguments)]
fn analyze_link_target<S: TreeStore>(
    store: &S,
    by_path: &BTreeMap<&[u8], &WalkEntry<S::Id>>,
    entry: &WalkEntry<S::Id>,
    target_path: &RepoPath,
    matched_at_link: &[&Entry],
    cache: &mut JsonCache<S::Id>,
    findings: &mut FindingSink,
) -> Result<(), EngineError> {
    if let Some(target) = by_path.get(target_path.as_bytes())
        && target.kind.is_checkout_file()
    {
        analyze_blob(
            store,
            &target.id,
            &entry.path,
            matched_at_link,
            cache,
            findings,
        )
    } else {
        findings.insert(simple_finding(
            Severity::High,
            SVK_SYMLINK_ANOMALY,
            entry.path.clone(),
            "symlink at catalog path resolves to non-file target",
        ));
        Ok(())
    }
}

/// Analyzes every catalog-matching virtual path projected through directory
/// symlinks and emits `SVK9002` for any link whose projection exceeded budgets.
pub(super) fn analyze_projected_catalog<S: TreeStore>(
    store: &S,
    snapshot: &TreeSnapshot<S::Id>,
    lookup: &DbLookup<'_>,
    by_path: &BTreeMap<&[u8], &WalkEntry<S::Id>>,
    cache: &mut JsonCache<S::Id>,
    resolve_budget: &mut ResolveBudget,
    findings: &mut FindingSink,
) -> Result<(), EngineError> {
    let projected = snapshot.project_catalog_paths(lookup, resolve_budget);
    for link_path in projected.budget_exceeded {
        findings.insert(simple_finding(
            unanalyzed_severity_for_location(lookup, &link_path, true),
            SVK_UNANALYZED_FILE,
            link_path,
            "directory symlink projection exceeds analysis budget",
        ));
    }
    for path in projected.gitlink_hits {
        findings.insert(simple_finding(
            unanalyzed_severity_for_location(lookup, &path, true),
            SVK_UNANALYZED_TREE_ENTRY,
            path,
            "projected catalog path resolves into a gitlink; contents unanalyzed",
        ));
    }
    for item in projected.paths {
        let unanalyzed_sev = unanalyzed_severity_for(&item.matched);
        match snapshot
            .index
            .resolve_with_budget(&item.virtual_path, resolve_budget)
        {
            Resolution::Path(real) | Resolution::CaseFolded(real) => {
                if let Some(target) = by_path.get(real.as_bytes())
                    && target.kind.is_checkout_file()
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
            // Submodule contents are unknown, so sticky `SVK9003`, never `SVK5003`.
            Resolution::EntersGitlink => {
                findings.insert(simple_finding(
                    unanalyzed_sev,
                    SVK_UNANALYZED_TREE_ENTRY,
                    item.virtual_path,
                    "projected symlink at catalog path resolves into a gitlink; contents unanalyzed",
                ));
            }
            Resolution::Unanalyzed | Resolution::CaseAmbiguous => {
                findings.insert(simple_finding(
                    unanalyzed_sev,
                    SVK_UNANALYZED_FILE,
                    item.virtual_path,
                    "projected symlink target could not be analyzed",
                ));
            }
            Resolution::Outside | Resolution::InvalidTarget | Resolution::TooManyHops => {
                findings.insert(simple_finding(
                    unanalyzed_sev,
                    SVK_SYMLINK_ANOMALY,
                    item.virtual_path,
                    "projected symlink at catalog path failed resolution",
                ));
            }
            Resolution::Dangling | Resolution::Root => {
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
