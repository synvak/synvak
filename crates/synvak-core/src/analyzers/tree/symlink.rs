//! Symlink resolution and bounded directory symlink projection (X6, ADR-0007 §1.3, ADR-0008 §5).

use std::collections::BTreeMap;

use synvak_db::Db;
use synvak_db::schema::Entry;

use super::{analyze_blob, matching_entries};
use crate::analyzers::budget::{FindingSink, JsonCache};
use crate::analyzers::signals::{SVK_SYMLINK_ANOMALY, SVK_UNANALYZED_FILE, simple_finding};
use crate::error::EngineError;
use crate::finding::Severity;
use crate::git::{EntryKind, Resolution, TreeIndex, TreeStore, WalkEntry};
use crate::path::RepoPath;

#[allow(clippy::too_many_arguments)]
pub(super) fn analyze_symlink<S: TreeStore>(
    store: &S,
    db: &Db,
    index: &TreeIndex,
    by_path: &BTreeMap<&[u8], &WalkEntry<S::Id>>,
    entry: &WalkEntry<S::Id>,
    matched_at_link: &[&Entry],
    projected_remaining: &mut usize,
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
        Resolution::Root => {
            // Directory symlink to repo root (e.g. `.vscode -> .`): project all
            // repository entries under `entry.path/`.
            project_dir_symlink(
                store,
                db,
                index,
                by_path,
                &entry.path,
                &[],
                projected_remaining,
                cache,
                findings,
            )?;
        }
        Resolution::Path(target_dir) if !by_path.contains_key(target_dir.as_bytes()) => {
            // Directory symlink (X6): project entries under `target_dir/` onto `entry.path/`.
            let mut prefix = target_dir.as_bytes().to_vec();
            prefix.push(b'/');
            project_dir_symlink(
                store,
                db,
                index,
                by_path,
                &entry.path,
                &prefix,
                projected_remaining,
                cache,
                findings,
            )?;
        }
        Resolution::Dangling | Resolution::Path(_) => {}
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn project_dir_symlink<S: TreeStore>(
    store: &S,
    db: &Db,
    index: &TreeIndex,
    by_path: &BTreeMap<&[u8], &WalkEntry<S::Id>>,
    link_path: &RepoPath,
    target_prefix: &[u8],
    projected_remaining: &mut usize,
    cache: &mut JsonCache<S::Id>,
    findings: &mut FindingSink,
) -> Result<(), EngineError> {
    // Use `BTreeMap::range` so looking up entries under `target_prefix` is
    // O(log N + k) instead of scanning the entire repository per symlink.
    let mut subtree = by_path
        .range(target_prefix..)
        .map(|(k, _)| *k)
        .take_while(|k| k.starts_with(target_prefix))
        .peekable();

    if subtree.peek().is_none() {
        return Ok(());
    }
    if *projected_remaining == 0 {
        findings.insert(simple_finding(
            Severity::High,
            SVK_UNANALYZED_FILE,
            link_path.clone(),
            "directory symlink projection exceeds analysis budget",
        ));
        return Ok(());
    }

    for sub_path in subtree {
        if *projected_remaining == 0 {
            findings.insert(simple_finding(
                Severity::High,
                SVK_UNANALYZED_FILE,
                link_path.clone(),
                "directory symlink projection exceeds analysis budget",
            ));
            return Ok(());
        }
        *projected_remaining -= 1;

        let rest = &sub_path[target_prefix.len()..];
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
                if let Some(target) = by_path.get(real.as_bytes())
                    && matches!(target.kind, EntryKind::Regular | EntryKind::Executable)
                {
                    analyze_blob(store, &target.id, &vpath, &matched, cache, findings)?;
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
