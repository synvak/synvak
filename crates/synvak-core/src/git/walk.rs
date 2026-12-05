//! Metadata-only tree walk (ADR-0008 §4): names, modes, and ids, never blob
//! contents.

use std::collections::BTreeSet;

use super::entry::{EntryKind, SkipReason, kind, skip_reason};
use super::store::{MODE_TREE, RawEntry, TreeStore};
use crate::error::EngineError;
use crate::path::RepoPath;

/// Most tree entries read in one walk. The depth limit alone does not bound a
/// tree that references the same subtree many times (a "git bomb").
pub const MAX_TREE_ENTRIES: usize = 1_000_000;

/// One file, symlink, or gitlink found by [`walk`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WalkEntry<Id> {
    /// Validated repository path.
    pub path: RepoPath,
    /// Kind from the git mode.
    pub kind: EntryKind,
    /// Object id, for [`TreeStore::read_blob`].
    pub id: Id,
}

/// An entry left out of the walk; reported, never dropped silently.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Skipped {
    /// Raw, untrusted path bytes; render through `EscapedText`.
    pub path: Vec<u8>,
    /// Why it was skipped.
    pub reason: SkipReason,
}

/// Result of [`walk`], both lists sorted by path bytes.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Walk<Id> {
    /// Walked entries, sorted by [`RepoPath`].
    pub entries: Vec<WalkEntry<Id>>,
    /// Entries left out, sorted by path.
    pub skipped: Vec<Skipped>,
}

/// Walks the tree `root` (`None` for an empty tree) without reading blobs.
///
/// # Errors
///
/// Returns [`EngineError::InvalidGitObject`] when a tree has two entries with
/// the same name, [`EngineError::MaxTreeEntriesExceeded`] past
/// [`MAX_TREE_ENTRIES`], and any store error. Nothing partial is returned.
///
/// # Examples
///
/// ```
/// use synvak_core::git::{EntryKind, MemTreeStore, RawEntry, walk};
///
/// # fn main() -> Result<(), synvak_core::EngineError> {
/// let mut store = MemTreeStore::new();
/// let blob = store.add_blob(b"echo synvak-fixture".to_vec());
/// let root = store.add_tree(vec![RawEntry { name: b"run.sh".to_vec(), mode: 0o100_755, id: blob }]);
/// let tree = walk(&store, Some(&root))?;
/// assert_eq!(tree.entries[0].path.as_bytes(), b"run.sh");
/// assert_eq!(tree.entries[0].kind, EntryKind::Executable);
/// # Ok(())
/// # }
/// ```
pub fn walk<S: TreeStore>(store: &S, root: Option<&S::Id>) -> Result<Walk<S::Id>, EngineError> {
    walk_with_limit(store, root, MAX_TREE_ENTRIES)
}

fn walk_with_limit<S: TreeStore>(
    store: &S,
    root: Option<&S::Id>,
    max_entries: usize,
) -> Result<Walk<S::Id>, EngineError> {
    let mut entries = Vec::new();
    let mut skipped = Vec::new();
    // Heap-backed stack (ADR-0006): a deep tree cannot overflow the call stack.
    // `depth` is the number of segments in `prefix`.
    let mut stack: Vec<(Vec<u8>, usize, S::Id)> = root
        .map(|id| (Vec::new(), 0, id.clone()))
        .into_iter()
        .collect();
    let mut seen: usize = 0;
    while let Some((prefix, depth, tree)) = stack.pop() {
        // The store stops at the remaining budget; the check below still
        // guards a store that ignores it.
        let raw = store.read_tree(&tree, max_entries.saturating_sub(seen))?;
        seen = seen.saturating_add(raw.len());
        if seen > max_entries {
            return Err(EngineError::MaxTreeEntriesExceeded);
        }
        check_unique(&raw)?;
        for RawEntry { name, mode, id } in raw {
            let path = join(&prefix, &name);
            let reason = skip_reason(&name, mode, depth);
            if let Some(reason) = reason {
                skipped.push(Skipped { path, reason });
            } else if mode == MODE_TREE {
                stack.push((path, depth + 1, id));
            } else {
                let path = RepoPath::new(path)?;
                entries.push(WalkEntry {
                    path,
                    kind: kind(mode),
                    id,
                });
            }
        }
    }
    // Output order never depends on store order or traversal order.
    entries.sort_by(|a, b| a.path.cmp(&b.path));
    skipped.sort_by(|a, b| a.path.cmp(&b.path).then(a.reason.cmp(&b.reason)));
    Ok(Walk { entries, skipped })
}

// A checkout of a tree with two equal names is ambiguous, so the tree is
// treated as corrupt rather than picking one.
fn check_unique<Id>(raw: &[RawEntry<Id>]) -> Result<(), EngineError> {
    let mut names = BTreeSet::new();
    for entry in raw {
        if !names.insert(entry.name.as_slice()) {
            return Err(EngineError::InvalidGitObject);
        }
    }
    Ok(())
}

fn join(prefix: &[u8], name: &[u8]) -> Vec<u8> {
    let mut path = Vec::with_capacity(prefix.len() + 1 + name.len());
    if !prefix.is_empty() {
        path.extend_from_slice(prefix);
        path.push(b'/');
    }
    path.extend_from_slice(name);
    path
}

#[cfg(test)]
mod tests {
    use super::{walk, walk_with_limit};
    use crate::error::EngineError;
    use crate::git::{EntryKind, MAX_NESTING_DEPTH, SkipReason};
    use crate::git::{MemId, MemTreeStore, RawEntry};

    fn entry(name: &[u8], mode: u16, id: MemId) -> RawEntry<MemId> {
        RawEntry {
            name: name.to_vec(),
            mode,
            id,
        }
    }

    fn paths(store: &MemTreeStore, root: MemId) -> Vec<Vec<u8>> {
        let tree = walk(store, Some(&root)).expect("walk");
        tree.entries
            .iter()
            .map(|e| e.path.as_bytes().to_vec())
            .collect()
    }

    #[test]
    fn sorts_by_full_path_not_store_order() {
        // The store lists the directory `a` before the file `a-b` (plain name
        // order); by full path "a-b" < "a/x" because '-' < '/', so the walk
        // must re-sort after descending.
        let mut s = MemTreeStore::new();
        let blob = s.add_blob(Vec::new());
        let dir = s.add_tree(vec![entry(b"x", 0o100_644, blob)]);
        let root = s.add_tree(vec![
            entry(b"a", 0o040_000, dir),
            entry(b"a-b", 0o100_644, blob),
        ]);
        assert_eq!(paths(&s, root), vec![b"a-b".to_vec(), b"a/x".to_vec()]);
        assert!(walk(&s, None).expect("empty").entries.is_empty());
    }

    #[test]
    fn never_descends_into_gitlinks() {
        let mut s = MemTreeStore::new();
        let blob = s.add_blob(Vec::new());
        let sub = s.add_tree(vec![entry(b"inner", 0o100_644, blob)]);
        let root = s.add_tree(vec![entry(b"g", 0o160_000, sub)]);
        let tree = walk(&s, Some(&root)).expect("walk");
        assert_eq!(tree.entries.len(), 1);
        assert_eq!(tree.entries[0].kind, EntryKind::Gitlink);
    }

    #[test]
    fn reports_skipped_entries_without_descending() {
        let mut s = MemTreeStore::new();
        let blob = s.add_blob(Vec::new());
        let sub = s.add_tree(vec![entry(b"config", 0o100_644, blob)]);
        let root = s.add_tree(vec![
            entry(b"ok", 0o100_644, blob),
            entry(b"a/b", 0o100_644, blob),
            entry(b".git", 0o040_000, sub),
        ]);
        let tree = walk(&s, Some(&root)).expect("walk");
        assert_eq!(paths(&s, root), vec![b"ok".to_vec()]);
        let skipped: Vec<(&[u8], SkipReason)> = tree
            .skipped
            .iter()
            .map(|k| (k.path.as_slice(), k.reason))
            .collect();
        assert_eq!(
            skipped,
            vec![
                (&b".git"[..], SkipReason::GitDir),
                (b"a/b", SkipReason::BadName)
            ]
        );
    }

    #[test]
    fn rejects_duplicate_names() {
        let mut s = MemTreeStore::new();
        let blob = s.add_blob(Vec::new());
        let root = s.add_tree(vec![
            entry(b"a", 0o100_644, blob),
            entry(b"a", 0o100_755, blob),
        ]);
        assert_eq!(walk(&s, Some(&root)), Err(EngineError::InvalidGitObject));
    }

    #[test]
    fn skips_directories_past_the_depth_limit() {
        // `levels` nested directories, then a file: the file has levels + 1 segments.
        let chain = |levels: usize| {
            let mut s = MemTreeStore::new();
            let blob = s.add_blob(Vec::new());
            let mut id = s.add_tree(vec![entry(b"f", 0o100_644, blob)]);
            for _ in 0..levels {
                id = s.add_tree(vec![entry(b"d", 0o040_000, id)]);
            }
            walk(&s, Some(&id)).expect("walk")
        };
        let ok = chain(MAX_NESTING_DEPTH - 1);
        assert_eq!(ok.entries.len(), 1);
        assert!(ok.skipped.is_empty());
        let deep = chain(MAX_NESTING_DEPTH);
        assert!(deep.entries.is_empty());
        assert_eq!(deep.skipped.len(), 1);
        assert_eq!(deep.skipped[0].reason, SkipReason::TooDeep);
        assert_eq!(
            deep.skipped[0].path.split(|&b| b == b'/').count(),
            MAX_NESTING_DEPTH
        );
    }

    #[test]
    fn fails_closed_past_the_entry_limit() {
        // Three names pointing at the same three-file subtree: 3 + 9 entries.
        let mut s = MemTreeStore::new();
        let blob = s.add_blob(Vec::new());
        let sub = s.add_tree(
            [b"a", b"b", b"c"]
                .map(|n| entry(n, 0o100_644, blob))
                .to_vec(),
        );
        let root = s.add_tree(
            [b"x", b"y", b"z"]
                .map(|n| entry(n, 0o040_000, sub))
                .to_vec(),
        );
        assert_eq!(
            walk_with_limit(&s, Some(&root), 12)
                .expect("walk")
                .entries
                .len(),
            9
        );
        assert_eq!(
            walk_with_limit(&s, Some(&root), 11),
            Err(EngineError::MaxTreeEntriesExceeded)
        );
        assert_eq!(
            walk(&s, Some(&MemId::Tree(7))),
            Err(EngineError::MissingGitObject)
        );
    }
}
