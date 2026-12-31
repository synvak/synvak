//! One walked and symlink-indexed git tree, shared by every analyzer so a
//! tree is walked once per analysis.

mod virtual_paths;

use crate::error::EngineError;
use crate::git::{
    EntryKind, Resolution, ResolveBudget, TreeIndex, TreeStore, Walk, WalkEntry, walk,
};
use crate::path::RepoPath;

/// Maximum cumulative virtual-path bytes projected through directory symlinks
/// per tree before failing closed with `SVK9002` (32 MiB, ADR-0008 §2).
pub const MAX_PROJECTED_SYMLINK_BYTES: usize = 32 * 1024 * 1024;

/// A metadata-only walk of one tree plus its symlink index.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TreeSnapshot<Id> {
    /// Walked entries and skipped entries, sorted by path.
    pub walk: Walk<Id>,
    /// Symlink index built from [`Self::walk`].
    pub index: TreeIndex,
}

impl<Id: Clone + Ord> TreeSnapshot<Id> {
    /// Walks `root` (`None` for an empty tree) and indexes its symlinks.
    ///
    /// # Errors
    ///
    /// Returns any error of [`walk`] or [`TreeIndex::from_walk`].
    pub fn read<S: TreeStore<Id = Id>>(store: &S, root: Option<&Id>) -> Result<Self, EngineError> {
        let walk = walk(store, root)?;
        let index = TreeIndex::from_walk(store, &walk)?;
        Ok(Self { walk, index })
    }

    /// Returns the walked entry stored exactly at `path`, if any.
    #[must_use]
    pub fn entry(&self, path: &RepoPath) -> Option<&WalkEntry<Id>> {
        // `walk.entries` is sorted by path, so lookups need no extra map.
        self.walk
            .entries
            .binary_search_by(|e| e.path.cmp(path))
            .ok()
            .and_then(|i| self.walk.entries.get(i))
    }

    /// Returns `true` when `path` is a non-empty plain directory (no symlinks,
    /// gitlinks, unknown modes, or skipped entries under `path/`) whose walked
    /// entries are byte-for-byte identical in both snapshots.
    ///
    /// Used by `diff` so pre-existing colliding directories (`Docs/` + `docs/`)
    /// do not keep firing `SVK5002` when untouched, while any addition, edit,
    /// or non-regular entry under the directory still alerts.
    pub(crate) fn same_plain_dir_subtree(&self, other: &Self, path: &RepoPath) -> bool
    where
        Id: PartialEq,
    {
        let mut prefix = Vec::with_capacity(path.as_bytes().len() + 1);
        prefix.extend_from_slice(path.as_bytes());
        prefix.push(b'/');
        let a = self.dir_entries(&prefix);
        let b = other.dir_entries(&prefix);
        let has_skipped = |snap: &Self| {
            snap.walk
                .skipped
                .iter()
                .any(|s| s.path == path.as_bytes() || s.path.starts_with(&prefix))
        };
        !a.is_empty()
            && a == b
            && !has_skipped(self)
            && !has_skipped(other)
            && a.iter()
                .all(|e| matches!(e.kind, EntryKind::Regular | EntryKind::Executable))
    }

    fn dir_entries(&self, prefix: &[u8]) -> &[WalkEntry<Id>] {
        let start = self
            .walk
            .entries
            .partition_point(|e| e.path.as_bytes() < prefix);
        let end = self.walk.entries[start..]
            .partition_point(|e| e.path.as_bytes().starts_with(prefix))
            + start;
        &self.walk.entries[start..end]
    }

    /// Follows symlinks from `path` and returns the regular or executable
    /// file it ends at, if any, including a unique case-folded match that a
    /// macOS or Windows checkout would open.
    #[must_use]
    pub fn resolve_file(&self, path: &RepoPath) -> Option<&WalkEntry<Id>> {
        let mut budget = ResolveBudget::new();
        self.resolve_file_with_budget(path, &mut budget)
    }

    /// Same as [`Self::resolve_file`], charging every processed path segment
    /// against `budget`.
    pub(crate) fn resolve_file_with_budget(
        &self,
        path: &RepoPath,
        budget: &mut ResolveBudget,
    ) -> Option<&WalkEntry<Id>> {
        let (Resolution::Path(real) | Resolution::CaseFolded(real)) =
            self.index.resolve_with_budget(path, budget)
        else {
            return None;
        };
        self.entry(&real).filter(|e| e.kind.is_checkout_file())
    }
}

#[cfg(test)]
mod tests {
    use super::TreeSnapshot;
    use crate::git::{MemTreeStore, RawEntry};
    use crate::path::RepoPath;

    #[test]
    fn resolve_file_follows_symlinks_to_regular_files() {
        let mut store = MemTreeStore::new();
        let script = store.add_blob(b"echo synvak-fixture\n".to_vec());
        let target = store.add_blob(b"run.sh".to_vec());
        let root = store.add_tree(vec![
            RawEntry {
                name: b"link.sh".to_vec(),
                mode: 0o120_000,
                id: target,
            },
            RawEntry {
                name: b"run.sh".to_vec(),
                mode: 0o100_755,
                id: script,
            },
        ]);
        let snap = TreeSnapshot::read(&store, Some(&root)).expect("snapshot");
        let link = RepoPath::new(b"link.sh".to_vec()).expect("path");
        let file = snap.resolve_file(&link).expect("resolved file");
        assert_eq!(file.path.as_bytes(), b"run.sh");
        let missing = RepoPath::new(b"missing.sh".to_vec()).expect("path");
        assert!(snap.resolve_file(&missing).is_none());
    }
}
