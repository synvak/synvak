//! In-memory [`TreeStore`]: trees are kept raw, so hostile shapes (duplicate
//! or bad names, odd modes, git bombs) are testable without a git repository.

use std::cmp::Reverse;
use std::collections::BTreeMap;
use std::sync::atomic::{AtomicU64, Ordering};

use synvak_db::fixture::{Case, FileMode, FixtureFile};

use super::store::{
    Blob, MODE_EXECUTABLE, MODE_REGULAR, MODE_SYMLINK, MODE_TREE, RawEntry, TreeStore,
};
use crate::error::EngineError;

/// Object id in a [`MemTreeStore`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum MemId {
    /// Index of a tree.
    Tree(usize),
    /// Index of a blob.
    Blob(usize),
}

/// A [`TreeStore`] built in memory, from raw parts or from a fixture case.
///
/// # Examples
///
/// ```
/// use synvak_core::git::{Blob, MemTreeStore, RawEntry, TreeStore};
///
/// # fn main() -> Result<(), synvak_core::EngineError> {
/// let mut store = MemTreeStore::new();
/// let blob = store.add_blob(b"echo synvak-fixture".to_vec());
/// let root = store.add_tree(vec![RawEntry { name: b"a.sh".to_vec(), mode: 0o100_644, id: blob }]);
/// assert_eq!(store.read_tree(&root, 1)?[0].name, b"a.sh");
/// assert_eq!(store.read_blob(&blob, 4)?, Blob::TooLarge { size: 19 });
/// # Ok(())
/// # }
/// ```
#[derive(Debug, Default)]
struct ReadStats(AtomicU64, AtomicU64);

impl Clone for ReadStats {
    fn clone(&self) -> Self {
        Self(
            AtomicU64::new(self.0.load(Ordering::Relaxed)),
            AtomicU64::new(self.1.load(Ordering::Relaxed)),
        )
    }
}

#[derive(Clone, Debug, Default)]
pub struct MemTreeStore {
    trees: Vec<Vec<RawEntry<MemId>>>,
    blobs: Vec<Vec<u8>>,
    stats: ReadStats,
}

impl MemTreeStore {
    /// Creates an empty store.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Number of full blob reads performed through [`TreeStore::read_blob`].
    #[must_use]
    pub fn blob_reads(&self) -> u64 {
        self.stats.0.load(Ordering::Relaxed)
    }

    /// Cumulative bytes returned by [`TreeStore::read_blob`].
    #[must_use]
    pub fn blob_bytes_read(&self) -> u64 {
        self.stats.1.load(Ordering::Relaxed)
    }

    /// Resets the read and byte counters to zero.
    pub fn reset_stats(&self) {
        self.stats.0.store(0, Ordering::Relaxed);
        self.stats.1.store(0, Ordering::Relaxed);
    }

    /// Adds a blob and returns its id.
    pub fn add_blob(&mut self, content: Vec<u8>) -> MemId {
        self.blobs.push(content);
        MemId::Blob(self.blobs.len() - 1)
    }

    /// Adds a tree exactly as given (no sorting or validation).
    pub fn add_tree(&mut self, entries: Vec<RawEntry<MemId>>) -> MemId {
        self.trees.push(entries);
        MemId::Tree(self.trees.len() - 1)
    }

    /// Builds the tree of a fixture case and returns the store and root id.
    ///
    /// Paths are not checked here: `Fixture::from_toml` validated them, and
    /// [`walk`](super::walk) validates every name again.
    #[must_use]
    pub fn from_case(case: &Case) -> (Self, MemId) {
        let mut store = Self::new();
        let mut dedup = BTreeMap::new();
        let root = store.insert_fixture_tree(&case.files, &mut dedup);
        (store, root)
    }

    /// Builds the optional `base` tree and `head` tree of a fixture case in one
    /// store, deduplicating identical blobs so unchanged files share one [`MemId`].
    #[must_use]
    pub fn from_diff_case(case: &Case) -> (Self, Option<MemId>, MemId) {
        let mut store = Self::new();
        let mut dedup = BTreeMap::new();
        let base = case
            .base
            .as_deref()
            .map(|files| store.insert_fixture_tree(files, &mut dedup));
        let head = store.insert_fixture_tree(&case.files, &mut dedup);
        (store, base, head)
    }

    fn insert_fixture_tree<'a>(
        &mut self,
        files: &'a [FixtureFile],
        dedup: &mut BTreeMap<&'a [u8], MemId>,
    ) -> MemId {
        let mut dirs: BTreeMap<Vec<u8>, Vec<RawEntry<MemId>>> = BTreeMap::new();
        for file in files {
            let (parent, name) = split_parent(&file.path);
            register_ancestors(&mut dirs, parent);
            let mode = match file.mode {
                FileMode::Regular => MODE_REGULAR,
                FileMode::Executable => MODE_EXECUTABLE,
                FileMode::Symlink => MODE_SYMLINK,
            };
            let id = *dedup
                .entry(file.content.as_slice())
                .or_insert_with(|| self.add_blob(file.content.clone()));
            dirs.entry(parent.to_vec()).or_default().push(RawEntry {
                name: name.to_vec(),
                mode,
                id,
            });
        }
        // Deepest directories first, so every subtree exists before its parent.
        let mut order: Vec<Vec<u8>> = dirs.keys().filter(|d| !d.is_empty()).cloned().collect();
        order.sort_by_key(|d| Reverse(d.iter().filter(|&&b| b == b'/').count()));
        for dir in order {
            let entries = dirs.remove(&dir).unwrap_or_default();
            let id = self.add_tree(entries);
            let (parent, name) = split_parent(&dir);
            dirs.entry(parent.to_vec()).or_default().push(RawEntry {
                name: name.to_vec(),
                mode: MODE_TREE,
                id,
            });
        }
        self.add_tree(dirs.remove(&Vec::new()).unwrap_or_default())
    }
}

impl TreeStore for MemTreeStore {
    type Id = MemId;

    fn read_tree(
        &self,
        id: &MemId,
        max_entries: usize,
    ) -> Result<Vec<RawEntry<MemId>>, EngineError> {
        let MemId::Tree(i) = *id else {
            return Err(EngineError::InvalidGitObject);
        };
        let entries = self.trees.get(i).ok_or(EngineError::MissingGitObject)?;
        if entries.len() > max_entries {
            return Err(EngineError::MaxTreeEntriesExceeded);
        }
        Ok(entries.clone())
    }

    fn blob_size(&self, id: &MemId) -> Result<u64, EngineError> {
        let MemId::Blob(i) = *id else {
            return Err(EngineError::InvalidGitObject);
        };
        let content = self.blobs.get(i).ok_or(EngineError::MissingGitObject)?;
        Ok(u64::try_from(content.len()).unwrap_or(u64::MAX))
    }

    fn read_blob(&self, id: &MemId, max_bytes: u64) -> Result<Blob, EngineError> {
        let MemId::Blob(i) = *id else {
            return Err(EngineError::InvalidGitObject);
        };
        let content = self.blobs.get(i).ok_or(EngineError::MissingGitObject)?;
        let size = u64::try_from(content.len()).unwrap_or(u64::MAX);
        Ok(if size > max_bytes {
            Blob::TooLarge { size }
        } else {
            self.stats.0.fetch_add(1, Ordering::Relaxed);
            self.stats.1.fetch_add(size, Ordering::Relaxed);
            Blob::Full(content.clone())
        })
    }
}

fn split_parent(path: &[u8]) -> (&[u8], &[u8]) {
    match path.iter().rposition(|&b| b == b'/') {
        Some(i) => (&path[..i], &path[i + 1..]),
        None => (&[], path),
    }
}

fn register_ancestors(dirs: &mut BTreeMap<Vec<u8>, Vec<RawEntry<MemId>>>, dir: &[u8]) {
    let mut end = Some(dir.len());
    while let Some(e) = end {
        dirs.entry(dir[..e].to_vec()).or_default();
        end = dir[..e]
            .iter()
            .rposition(|&b| b == b'/')
            .or((e > 0).then_some(0));
    }
}

#[cfg(test)]
mod tests {
    use synvak_db::Fixture;

    use super::{MemId, MemTreeStore};
    use crate::error::EngineError;
    use crate::git::{Blob, EntryKind, RawEntry, TreeStore, walk};

    const ANY: usize = usize::MAX;

    const DOC: &str = r#"
[[case]]
name = "hit"
expect = "match"
files = [
  { path = "run.sh", mode = "100755", content = "echo synvak-fixture" },
  { path = ".vscode/tasks.json", content = "{}" },
  { path = "a/b/c.txt", content = "x" },
  { path = "link", symlink_target = "a/b/c.txt" },
]
[[case]]
name = "miss"
expect = "no_match"
files = []
"#;

    fn names(store: &MemTreeStore, id: MemId) -> Vec<(Vec<u8>, u16)> {
        let mut out: Vec<_> = store
            .read_tree(&id, ANY)
            .expect("tree")
            .into_iter()
            .map(|e| (e.name, e.mode))
            .collect();
        out.sort();
        out
    }

    fn child(store: &MemTreeStore, id: MemId, name: &[u8]) -> MemId {
        store
            .read_tree(&id, ANY)
            .expect("tree")
            .into_iter()
            .find(|e| e.name == name)
            .expect("child")
            .id
    }

    #[test]
    fn builds_nested_trees_from_a_fixture_case() {
        let fixture = Fixture::from_toml("ide.vscode.example", DOC, |_| None).expect("fixture");
        let (store, root) = MemTreeStore::from_case(&fixture.cases[0]);
        let expected: [(&[u8], u16); 4] = [
            (b".vscode", 0o040_000),
            (b"a", 0o040_000),
            (b"link", 0o120_000),
            (b"run.sh", 0o100_755),
        ];
        let expected: Vec<(Vec<u8>, u16)> =
            expected.iter().map(|(n, m)| (n.to_vec(), *m)).collect();
        assert_eq!(names(&store, root), expected);
        let b = child(&store, child(&store, root, b"a"), b"b");
        assert_eq!(names(&store, b), vec![(b"c.txt".to_vec(), 0o100_644)]);
        let link = store.read_blob(&child(&store, root, b"link"), 64);
        assert_eq!(link, Ok(Blob::Full(b"a/b/c.txt".to_vec())));

        let (empty, root) = MemTreeStore::from_case(&fixture.cases[1]);
        assert!(empty.read_tree(&root, ANY).expect("tree").is_empty());
    }

    #[test]
    fn walks_a_fixture_case_end_to_end() {
        let fixture = Fixture::from_toml("ide.vscode.example", DOC, |_| None).expect("fixture");
        let (store, root) = MemTreeStore::from_case(&fixture.cases[0]);
        let tree = walk(&store, Some(&root)).expect("walk");
        let got: Vec<(&[u8], EntryKind)> = tree
            .entries
            .iter()
            .map(|e| (e.path.as_bytes(), e.kind))
            .collect();
        assert_eq!(
            got,
            vec![
                (&b".vscode/tasks.json"[..], EntryKind::Regular),
                (b"a/b/c.txt", EntryKind::Regular),
                (b"link", EntryKind::Symlink),
                (b"run.sh", EntryKind::Executable),
            ]
        );
        assert!(tree.skipped.is_empty());
    }

    #[test]
    fn reads_blobs_under_a_budget_and_rejects_wrong_kinds() {
        let mut store = MemTreeStore::new();
        let blob = store.add_blob(b"12345".to_vec());
        let tree = store.add_tree(Vec::new());
        assert_eq!(store.read_blob(&blob, 5), Ok(Blob::Full(b"12345".to_vec())));
        assert_eq!(store.read_blob(&blob, 4), Ok(Blob::TooLarge { size: 5 }));
        assert_eq!(
            store.read_blob(&tree, 5),
            Err(EngineError::InvalidGitObject)
        );
        assert_eq!(
            store.read_tree(&blob, ANY),
            Err(EngineError::InvalidGitObject)
        );
        assert_eq!(
            store.read_tree(&MemId::Tree(9), ANY),
            Err(EngineError::MissingGitObject)
        );
    }

    #[test]
    fn read_tree_enforces_the_entry_budget() {
        let mut store = MemTreeStore::new();
        let blob = store.add_blob(Vec::new());
        let entry = |name: &[u8]| RawEntry {
            name: name.to_vec(),
            mode: 0o100_644,
            id: blob,
        };
        let tree = store.add_tree(vec![entry(b"a"), entry(b"b")]);
        assert_eq!(store.read_tree(&tree, 2).map(|v| v.len()), Ok(2));
        assert_eq!(
            store.read_tree(&tree, 1),
            Err(EngineError::MaxTreeEntriesExceeded)
        );
    }
}
