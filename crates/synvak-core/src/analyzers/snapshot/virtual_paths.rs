//! Bounded recursive virtual-path projection for directory symlinks (X6).
//!
//! Shared by both `analyze_tree` and `X25` indirection so every analyzer sees
//! the exact same set of catalog-matching paths reachable through directory
//! symlinks (including nested directory symlinks such as
//! `.devcontainer -> stage`, `stage/app -> ../payload`).

use std::collections::{BTreeMap, BTreeSet, VecDeque};

use synvak_db::schema::Entry;

use super::{MAX_PROJECTED_SYMLINK_BYTES, TreeSnapshot};
use crate::analyzers::tree::gitlink::{GitlinkCheck, is_catalog_location, links_into_gitlink};
use crate::analyzers::tree::{DbLookup, MAX_PROJECTED_SYMLINK_PATHS};
use crate::git::{
    EntryKind, MAX_PATH_BYTES, MAX_SYMLINK_HOPS, Resolution, ResolveBudget, WalkEntry,
};
use crate::path::RepoPath;

/// One catalog-matching virtual path projected through one or more directory symlinks.
#[derive(Clone, Debug)]
pub(crate) struct ProjectedCatalogPath<'db> {
    /// Virtual repository path as seen through the symlink chain.
    pub(crate) virtual_path: RepoPath,
    /// Database entries whose globs match `virtual_path`.
    pub(crate) matched: Vec<&'db Entry>,
}

/// Deterministic projection of all directory symlinks in a [`TreeSnapshot`].
#[derive(Clone, Debug, Default)]
pub(crate) struct ProjectedCatalog<'db> {
    /// Catalog-matching virtual paths, deduplicated and ordered by `RepoPath`.
    pub(crate) paths: Vec<ProjectedCatalogPath<'db>>,
    /// Root directory symlink paths where projection hit a hop or path budget.
    pub(crate) budget_exceeded: BTreeSet<RepoPath>,
    /// Projected catalog locations that are, or link to or into, a gitlink.
    pub(crate) gitlink_hits: BTreeSet<RepoPath>,
}

impl<Id: Clone + Ord> TreeSnapshot<Id> {
    /// Projects all directory symlinks in this snapshot using a bounded BFS
    /// worklist and returns every catalog-matching virtual path plus any link
    /// paths that exhausted the projection or hop budget.
    pub(crate) fn project_catalog_paths<'db>(
        &self,
        lookup: &DbLookup<'db>,
        resolve_budget: &mut ResolveBudget,
    ) -> ProjectedCatalog<'db> {
        let mut out = ProjectedCatalog::default();
        #[cfg(test)]
        {
            resolve_budget.projection.invocations += 1;
        }
        let has_symlinks = self
            .walk
            .entries
            .iter()
            .any(|e| e.kind == EntryKind::Symlink);
        if !has_symlinks {
            return out;
        }

        let by_path: BTreeMap<&[u8], &WalkEntry<Id>> = self
            .walk
            .entries
            .iter()
            .map(|e| (e.path.as_bytes(), e))
            .collect();

        let mut projected_remaining = MAX_PROJECTED_SYMLINK_PATHS;
        let mut projected_bytes_remaining = MAX_PROJECTED_SYMLINK_BYTES;
        let mut collected: BTreeMap<RepoPath, Vec<&'db Entry>> = BTreeMap::new();

        for entry in &self.walk.entries {
            if entry.kind != EntryKind::Symlink {
                continue;
            }
            // Symlinks whose own path matches the catalog are handled directly
            // (or flagged as non-file targets, including `Resolution::Root`).
            if !lookup.matching_entries(&entry.path).is_empty() {
                continue;
            }
            let initial_prefix = match self.index.resolve_with_budget(&entry.path, resolve_budget) {
                Resolution::Root => Vec::new(),
                // A case-folded directory is reachable on macOS/Windows hosts.
                Resolution::Path(target_dir) | Resolution::CaseFolded(target_dir)
                    if !by_path.contains_key(target_dir.as_bytes()) =>
                {
                    let mut prefix = target_dir.as_bytes().to_vec();
                    prefix.push(b'/');
                    prefix
                }
                // Budget truncations mean "unknown", never "no target": a host
                // following more links (Linux allows 40) may still reach a
                // directory, so fail closed exactly like nested links below.
                Resolution::TooManyHops | Resolution::Unanalyzed | Resolution::CaseAmbiguous => {
                    out.budget_exceeded.insert(entry.path.clone());
                    continue;
                }
                _ => continue,
            };
            self.project_from_link(
                lookup,
                &by_path,
                &entry.path,
                initial_prefix,
                resolve_budget,
                &mut projected_remaining,
                &mut projected_bytes_remaining,
                &mut collected,
                &mut out.budget_exceeded,
                &mut out.gitlink_hits,
            );
        }

        out.paths = collected
            .into_iter()
            .map(|(virtual_path, matched)| ProjectedCatalogPath {
                virtual_path,
                matched,
            })
            .collect();
        #[cfg(test)]
        {
            resolve_budget.projection.retained +=
                u64::try_from(out.paths.len()).unwrap_or(u64::MAX);
        }
        out
    }

    #[allow(clippy::too_many_arguments)]
    fn project_from_link<'db>(
        &self,
        lookup: &DbLookup<'db>,
        by_path: &BTreeMap<&[u8], &WalkEntry<Id>>,
        root_link: &RepoPath,
        initial_prefix: Vec<u8>,
        resolve_budget: &mut ResolveBudget,
        projected_remaining: &mut usize,
        projected_bytes_remaining: &mut usize,
        collected: &mut BTreeMap<RepoPath, Vec<&'db Entry>>,
        budget_exceeded: &mut BTreeSet<RepoPath>,
        gitlink_hits: &mut BTreeSet<RepoPath>,
    ) {
        let mut queue: VecDeque<(RepoPath, Vec<u8>, usize)> = VecDeque::new();
        let mut visited_virtual: BTreeSet<Vec<u8>> = BTreeSet::new();
        visited_virtual.insert(root_link.as_bytes().to_vec());
        queue.push_back((root_link.clone(), initial_prefix, 1));

        while let Some((virtual_prefix, target_prefix, depth)) = queue.pop_front() {
            let mut subtree = by_path
                .range(target_prefix.as_slice()..)
                .take_while(|(k, _)| k.starts_with(target_prefix.as_slice()))
                .peekable();

            if subtree.peek().is_none() {
                continue;
            }
            if *projected_remaining == 0 {
                budget_exceeded.insert(root_link.clone());
                return;
            }

            for (&sub_path, &sub_entry) in subtree {
                if *projected_remaining == 0 {
                    budget_exceeded.insert(root_link.clone());
                    return;
                }
                *projected_remaining -= 1;
                #[cfg(test)]
                {
                    resolve_budget.projection.visited += 1;
                }

                let rest = &sub_path[target_prefix.len()..];
                let projected_len = virtual_prefix.as_bytes().len() + 1 + rest.len();
                if projected_len > MAX_PATH_BYTES {
                    budget_exceeded.insert(root_link.clone());
                    continue;
                }
                if projected_len > *projected_bytes_remaining {
                    budget_exceeded.insert(root_link.clone());
                    return;
                }
                *projected_bytes_remaining -= projected_len;
                let mut vbytes = Vec::with_capacity(projected_len);
                vbytes.extend_from_slice(virtual_prefix.as_bytes());
                vbytes.push(b'/');
                vbytes.extend_from_slice(rest);
                let Ok(vpath) = RepoPath::new(vbytes) else {
                    continue;
                };
                // Same rule as physical paths (`flag_catalog_gitlinks`): a
                // submodule a checkout fills at a catalog location is unknown.
                // Resolution runs last: only links at catalog locations pay for it.
                if matches!(sub_entry.kind, EntryKind::Gitlink | EntryKind::Symlink)
                    && is_catalog_location(lookup, &vpath)
                {
                    if sub_entry.kind == EntryKind::Gitlink {
                        gitlink_hits.insert(vpath);
                        continue;
                    }
                    match links_into_gitlink(self, by_path, &vpath, resolve_budget) {
                        GitlinkCheck::IntoGitlink => {
                            gitlink_hits.insert(vpath);
                            continue;
                        }
                        GitlinkCheck::Unanalyzed => {
                            budget_exceeded.insert(root_link.clone());
                            continue;
                        }
                        GitlinkCheck::None => {}
                    }
                }

                let matched = lookup.matching_entries(&vpath);
                if !matched.is_empty() {
                    collected.entry(vpath.clone()).or_insert(matched);
                    continue;
                }

                // Descend into nested directory symlinks up to MAX_SYMLINK_HOPS.
                if sub_entry.kind == EntryKind::Symlink {
                    let next_prefix = match self.index.resolve_with_budget(&vpath, resolve_budget) {
                        Resolution::Root => Some(Vec::new()),
                        Resolution::Path(next_dir) | Resolution::CaseFolded(next_dir)
                            if !by_path.contains_key(next_dir.as_bytes()) =>
                        {
                            let mut p = next_dir.as_bytes().to_vec();
                            p.push(b'/');
                            Some(p)
                        }
                        Resolution::TooManyHops
                        | Resolution::Unanalyzed
                        | Resolution::CaseAmbiguous => {
                            budget_exceeded.insert(root_link.clone());
                            None
                        }
                        _ => None,
                    };
                    if let Some(next_prefix) = next_prefix {
                        if depth >= MAX_SYMLINK_HOPS {
                            budget_exceeded.insert(root_link.clone());
                            continue;
                        }
                        if visited_virtual.insert(vpath.as_bytes().to_vec()) {
                            queue.push_back((vpath, next_prefix, depth + 1));
                        }
                    }
                }
            }
        }
    }
}
