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

use super::lookup::DbLookup;
use crate::analyzers::budget::FindingSink;
use crate::analyzers::signals::{SVK_UNANALYZED_FILE, SVK_UNANALYZED_TREE_ENTRY, simple_finding};
use crate::analyzers::snapshot::TreeSnapshot;
use crate::finding::Severity;
use crate::git::{EntryKind, Resolution, ResolveBudget, WalkEntry};
use crate::path::RepoPath;

/// Outcome of checking whether a symlink reaches a gitlink.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum GitlinkCheck {
    /// Resolves to or continues below a gitlink.
    IntoGitlink,
    /// Resolution failed closed (e.g. resolver budget exhausted or too-deep).
    Unanalyzed,
    /// Does not reach a gitlink.
    None,
}

/// Emits `SVK9003` for every gitlink, or symlink into a gitlink, that sits at
/// a catalog path or catalog directory, and `SVK9002` if resolution is unanalyzed.
pub(super) fn flag_catalog_gitlinks<Id: Clone + Ord>(
    snapshot: &TreeSnapshot<Id>,
    lookup: &DbLookup<'_>,
    by_path: &BTreeMap<&[u8], &WalkEntry<Id>>,
    resolve_budget: &mut ResolveBudget,
    findings: &mut FindingSink,
) {
    for entry in &snapshot.walk.entries {
        if !matches!(entry.kind, EntryKind::Gitlink | EntryKind::Symlink)
            || !is_catalog_location(lookup, &entry.path)
        {
            continue;
        }
        let (signal, message) = match entry.kind {
            EntryKind::Gitlink => (
                SVK_UNANALYZED_TREE_ENTRY,
                "catalog directory backed by gitlink; contents unanalyzed",
            ),
            _ => match links_into_gitlink(snapshot, by_path, &entry.path, resolve_budget) {
                GitlinkCheck::IntoGitlink => (
                    SVK_UNANALYZED_TREE_ENTRY,
                    "catalog directory symlink resolves into a gitlink; contents unanalyzed",
                ),
                GitlinkCheck::Unanalyzed => (
                    SVK_UNANALYZED_FILE,
                    "catalog directory symlink could not be analyzed within resolution budget",
                ),
                GitlinkCheck::None => continue,
            },
        };
        findings.insert(simple_finding(
            unanalyzed_severity_for_location(lookup, &entry.path, true),
            signal,
            entry.path.clone(),
            message,
        ));
    }
}

/// `path` is a catalog path itself, or a literal directory prefix of one
/// (each entry's `case_sensitive` honored).
pub(crate) fn is_catalog_location(lookup: &DbLookup<'_>, path: &RepoPath) -> bool {
    lookup.is_catalog_location(path)
}

/// Fail-closed severity floor for an unanalyzed path or directory location
/// (ADR-0009 §4): `Critical` when any `auto` + `none` entry covers `path`,
/// otherwise `High`.
pub(crate) fn unanalyzed_severity_for_location(
    lookup: &DbLookup<'_>,
    path: &RepoPath,
    include_recursive_dir: bool,
) -> Severity {
    lookup.unanalyzed_severity_for_location(path, include_recursive_dir)
}

/// Checks whether `link` resolves to a gitlink, continues into one, or cannot
/// be analyzed within `resolve_budget`.
pub(crate) fn links_into_gitlink<Id: Clone + Ord>(
    snapshot: &TreeSnapshot<Id>,
    by_path: &BTreeMap<&[u8], &WalkEntry<Id>>,
    link: &RepoPath,
    resolve_budget: &mut ResolveBudget,
) -> GitlinkCheck {
    match snapshot.index.resolve_with_budget(link, resolve_budget) {
        Resolution::EntersGitlink => GitlinkCheck::IntoGitlink,
        Resolution::Unanalyzed => GitlinkCheck::Unanalyzed,
        Resolution::Path(p) | Resolution::CaseFolded(p)
            if by_path
                .get(p.as_bytes())
                .is_some_and(|e| e.kind == EntryKind::Gitlink) =>
        {
            GitlinkCheck::IntoGitlink
        }
        _ => GitlinkCheck::None,
    }
}
