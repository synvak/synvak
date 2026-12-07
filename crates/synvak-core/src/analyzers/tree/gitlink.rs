//! Fail-closed detection of catalog directories backed by gitlinks (submodules).
//!
//! A recursive submodule checkout (`--recurse-submodules`, CI `submodules:
//! recursive`) fills a gitlink with another repository's files, which synvak
//! never walks. When that directory is where the catalog expects autorun
//! configs (`.vscode`, `.devcontainer`, ...), its contents are unknown, so it
//! is reported as an unanalyzed tree entry (`SVK9003`, sticky in `diff`).
//!
//! Only literal catalog directories count: a `**/` prefix such as
//! `**/build.rs` matches every directory, so ordinary submodules like
//! `third_party/foo` stay silent.

use std::collections::BTreeMap;

use synvak_db::Db;

use super::matching_entries;
use crate::analyzers::budget::FindingSink;
use crate::analyzers::glob::matches_glob;
use crate::analyzers::signals::{SVK_UNANALYZED_TREE_ENTRY, simple_finding};
use crate::analyzers::snapshot::TreeSnapshot;
use crate::finding::Severity;
use crate::git::{EntryKind, Resolution, WalkEntry};
use crate::path::RepoPath;

/// Emits `SVK9003` for every gitlink, or symlink into a gitlink, that sits at
/// a catalog path or catalog directory.
pub(super) fn flag_catalog_gitlinks<Id: Clone + Ord>(
    snapshot: &TreeSnapshot<Id>,
    db: &Db,
    by_path: &BTreeMap<&[u8], &WalkEntry<Id>>,
    findings: &mut FindingSink,
) {
    for entry in &snapshot.walk.entries {
        if !matches!(entry.kind, EntryKind::Gitlink | EntryKind::Symlink)
            || !is_catalog_location(db, &entry.path)
        {
            continue;
        }
        let message = match entry.kind {
            EntryKind::Gitlink => "catalog directory backed by gitlink; contents unanalyzed",
            _ if links_into_gitlink(snapshot, by_path, &entry.path) => {
                "catalog directory symlink resolves into a gitlink; contents unanalyzed"
            }
            _ => continue,
        };
        findings.insert(simple_finding(
            Severity::High,
            SVK_UNANALYZED_TREE_ENTRY,
            entry.path.clone(),
            message,
        ));
    }
}

/// `path` is a catalog path itself, or a literal directory prefix of one
/// (each entry's `case_sensitive` honored).
fn is_catalog_location(db: &Db, path: &RepoPath) -> bool {
    if !matching_entries(db, path).is_empty() {
        return true;
    }
    db.entries().iter().any(|entry| {
        entry.paths.iter().any(|pattern| {
            let segments: Vec<&str> = pattern.split('/').collect();
            let dirs = &segments[..segments.len().saturating_sub(1)];
            // A prefix ending in `**` matches any directory, so it never counts.
            (1..=dirs.len()).any(|k| {
                dirs[k - 1] != "**"
                    && matches_glob(&dirs[..k].join("/"), path, entry.case_sensitive)
            })
        })
    })
}

/// `link` resolves to a gitlink, or its target passes through one (contents
/// a checkout fills from the submodule but the walk never saw).
fn links_into_gitlink<Id: Clone + Ord>(
    snapshot: &TreeSnapshot<Id>,
    by_path: &BTreeMap<&[u8], &WalkEntry<Id>>,
    link: &RepoPath,
) -> bool {
    let is_gitlink = |res: Resolution| match res {
        Resolution::Path(p) | Resolution::CaseFolded(p) => by_path
            .get(p.as_bytes())
            .is_some_and(|e| e.kind == EntryKind::Gitlink),
        _ => false,
    };
    let index = &snapshot.index;
    if is_gitlink(index.resolve(link)) {
        return true;
    }
    // Entering a gitlink's contents is `Dangling` for the walked tree, so
    // probe each lexical prefix of the target (`.vscode -> sub/inner`).
    let Some(target) = index.link_target(link) else {
        return false;
    };
    let link_bytes = link.as_bytes();
    let parent = link_bytes
        .iter()
        .rposition(|&b| b == b'/')
        .map_or(&[][..], |i| &link_bytes[..i]);
    let mut segments: Vec<&[u8]> = parent
        .split(|&b| b == b'/')
        .filter(|s| !s.is_empty())
        .collect();
    for seg in target.split(|&b| b == b'/') {
        match seg {
            b"" | b"." => {}
            b".." => {
                if segments.pop().is_none() {
                    return false;
                }
            }
            s => segments.push(s),
        }
    }
    (1..segments.len()).any(|k| {
        RepoPath::new(segments[..k].join(&b'/')).is_ok_and(|p| is_gitlink(index.resolve(&p)))
    })
}
