//! Symlink resolution inside one git tree (X6): link targets are read as data
//! and resolved against the tree, never against the host filesystem (ADR-0007).

mod fold;
mod resolve;

pub use resolve::MAX_RESOLVE_STEPS;
pub(crate) use resolve::ResolveBudget;

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

use super::entry::EntryKind;
use super::entry::SkipReason;
use super::store::{Blob, TreeStore};
use super::walk::Walk;
use crate::error::EngineError;
use crate::path::RepoPath;

/// Most symlinks followed while resolving one path (ADR-0006).
pub const MAX_SYMLINK_HOPS: usize = 16;

/// Longest accepted link target, in bytes (`PATH_MAX` on Linux).
pub const MAX_TARGET_BYTES: usize = 4096;

/// Maximum cumulative unique symlink target bytes read per tree (32 MiB).
pub const MAX_TOTAL_SYMLINK_TARGET_BYTES: usize = 32 * 1024 * 1024;

/// What a walked path is, for resolution purposes.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Node {
    /// A file, gitlink, or entry of unknown mode: never traversed into.
    Leaf,
    /// A symlink and its raw target bytes.
    Symlink(Vec<u8>),
    /// A symlink whose target is longer than [`MAX_TARGET_BYTES`] (not read).
    OversizedSymlink,
}

/// Outcome of [`TreeIndex::resolve`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Resolution {
    /// The path ends at this entry or directory.
    Path(RepoPath),
    /// The path ends at the tree root.
    Root,
    /// An absolute target (POSIX, `\`-rooted, or a drive prefix such as `C:`),
    /// `..` above the root, or a path into the checkout's `.git` directory.
    Outside,
    /// A component does not exist, or a non-directory is used as one.
    Dangling,
    /// A link target is empty, contains NUL or `\` (which may be read as a
    /// separator or absolute path on Windows), or exceeds [`MAX_TARGET_BYTES`].
    InvalidTarget,
    /// More than [`MAX_SYMLINK_HOPS`] links were followed (cycles included).
    TooManyHops,
    /// The path enters a directory skipped as [`SkipReason::TooDeep`], whose
    /// contents were never walked, reaches a symlink left unread once
    /// [`MAX_TOTAL_SYMLINK_TARGET_BYTES`] was spent, or exhausts
    /// [`MAX_RESOLVE_STEPS`].
    Unanalyzed,
    /// The path continues below a gitlink, whose submodule contents a
    /// recursive checkout fills but the walk never saw.
    EntersGitlink,
    /// Exact resolution is [`Self::Dangling`], but ASCII case folding of
    /// missing components (as on default macOS and Windows filesystems)
    /// reaches exactly this entry or directory.
    CaseFolded(RepoPath),
    /// Exact resolution is [`Self::Dangling`], and ASCII case folding matches
    /// more than one entry for a component or ends at the tree root, so the
    /// host-dependent target cannot be chosen deterministically.
    CaseAmbiguous,
}

#[derive(Clone, Debug, PartialEq, Eq)]
enum StoredNode {
    Leaf,
    Gitlink,
    Symlink(Arc<[u8]>),
    OversizedSymlink,
    /// A valid-size link skipped by the per-tree byte budget: unknown, never invalid.
    BudgetExceeded,
}

impl From<Node> for StoredNode {
    fn from(node: Node) -> Self {
        match node {
            Node::Leaf => Self::Leaf,
            Node::Symlink(v) => Self::Symlink(Arc::from(v)),
            Node::OversizedSymlink => Self::OversizedSymlink,
        }
    }
}

/// Paths of one walked tree, indexed for symlink resolution.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct TreeIndex {
    nodes: BTreeMap<Vec<u8>, StoredNode>,
    dirs: BTreeSet<Vec<u8>>,
    too_deep: BTreeSet<Vec<u8>>,
    /// Parent directory bytes to ASCII-lowercased names to every real name.
    folded: fold::FoldMap,
    /// Full paths whose `(parent, lower_name)` collides with at least one
    /// directory (`dirs` or `too_deep`), precomputed once for O(log N) lookups
    /// without per-step allocations during symlink resolution.
    ambiguous_dirs: BTreeSet<Vec<u8>>,
}

impl TreeIndex {
    /// Indexes walked paths; every proper prefix of a path is a directory.
    ///
    /// # Examples
    ///
    /// ```
    /// use synvak_core::RepoPath;
    /// use synvak_core::git::{Node, Resolution, TreeIndex};
    ///
    /// # fn main() -> Result<(), synvak_core::EngineError> {
    /// let index = TreeIndex::new([
    ///     (RepoPath::new(b".vscode".to_vec())?, Node::Symlink(b"payload".to_vec())),
    ///     (RepoPath::new(b"payload/tasks.json".to_vec())?, Node::Leaf),
    /// ]);
    /// let tasks = RepoPath::new(b".vscode/tasks.json".to_vec())?;
    /// let real = RepoPath::new(b"payload/tasks.json".to_vec())?;
    /// assert_eq!(index.resolve(&tasks), Resolution::Path(real));
    /// # Ok(())
    /// # }
    /// ```
    #[must_use]
    pub fn new(nodes: impl IntoIterator<Item = (RepoPath, Node)>) -> Self {
        let mut index = Self::default();
        for (path, node) in nodes {
            index.add_parents(path.as_bytes());
            index.register_fold(path.as_bytes());
            index.nodes.insert(path.as_bytes().to_vec(), node.into());
        }
        index.compute_ambiguous_dirs();
        index
    }

    /// Returns the raw target bytes of the symlink walked at `path`, if any.
    #[must_use]
    pub fn link_target(&self, path: &RepoPath) -> Option<&[u8]> {
        match self.nodes.get(path.as_bytes()) {
            Some(StoredNode::Symlink(target)) => Some(target),
            _ => None,
        }
    }

    fn add_parents(&mut self, path: &[u8]) {
        for (i, &b) in path.iter().enumerate() {
            if b == b'/' && !self.dirs.contains(&path[..i]) {
                self.dirs.insert(path[..i].to_vec());
                self.register_fold(&path[..i]);
            }
        }
    }

    /// Indexes a walk, deduplicating symlink target blobs by object id and
    /// enforcing [`MAX_TOTAL_SYMLINK_TARGET_BYTES`].
    ///
    /// # Errors
    ///
    /// Returns any error of [`TreeStore::blob_size`] or [`TreeStore::read_blob`].
    pub fn from_walk<S: TreeStore>(store: &S, walk: &Walk<S::Id>) -> Result<Self, EngineError> {
        let max = u64::try_from(MAX_TARGET_BYTES).unwrap_or(u64::MAX);
        let mut index = Self::default();
        let mut target_cache: BTreeMap<S::Id, StoredNode> = BTreeMap::new();
        let mut total_target_bytes: usize = 0;
        for entry in &walk.entries {
            let node = if entry.kind == EntryKind::Symlink {
                if let Some(cached) = target_cache.get(&entry.id) {
                    cached.clone()
                } else {
                    let size = store.blob_size(&entry.id)?;
                    let size_usize = usize::try_from(size).unwrap_or(usize::MAX);
                    let stored = if size > max {
                        StoredNode::OversizedSymlink
                    } else if total_target_bytes.saturating_add(size_usize)
                        > MAX_TOTAL_SYMLINK_TARGET_BYTES
                    {
                        StoredNode::BudgetExceeded
                    } else if let Blob::Full(target) = store.read_blob(&entry.id, max)? {
                        total_target_bytes = total_target_bytes.saturating_add(target.len());
                        StoredNode::Symlink(Arc::from(target))
                    } else {
                        StoredNode::OversizedSymlink
                    };
                    target_cache.insert(entry.id.clone(), stored.clone());
                    stored
                }
            } else if entry.kind == EntryKind::Gitlink {
                StoredNode::Gitlink
            } else {
                StoredNode::Leaf
            };
            index.add_parents(entry.path.as_bytes());
            index.register_fold(entry.path.as_bytes());
            index.nodes.insert(entry.path.as_bytes().to_vec(), node);
        }
        // A checkout still creates the parents of skipped entries. `BadName`
        // and `TooLong` are left out so malformed/truncated names never invent parents.
        for skipped in &walk.skipped {
            match skipped.reason {
                SkipReason::BadName | SkipReason::TooLong => {}
                SkipReason::GitDir => index.add_parents(&skipped.path),
                SkipReason::TooDeep => {
                    index.add_parents(&skipped.path);
                    index.register_fold(&skipped.path);
                    index.too_deep.insert(skipped.path.clone());
                }
            }
        }
        index.compute_ambiguous_dirs();
        Ok(index)
    }
}

#[cfg(test)]
mod tests {
    use super::{MAX_SYMLINK_HOPS, MAX_TARGET_BYTES, Node, Resolution, TreeIndex};
    use crate::git::{MemTreeStore, RawEntry, walk};
    use crate::path::RepoPath;

    fn p(path: &str) -> RepoPath {
        RepoPath::new(path.as_bytes().to_vec()).expect("valid path")
    }

    fn index(nodes: &[(&str, Option<&str>)]) -> TreeIndex {
        TreeIndex::new(nodes.iter().map(|&(path, target)| {
            let node = target.map_or(Node::Leaf, |t| Node::Symlink(t.as_bytes().to_vec()));
            (p(path), node)
        }))
    }

    fn resolve(nodes: &[(&str, Option<&str>)], path: &str) -> Resolution {
        index(nodes).resolve(&p(path))
    }

    #[test]
    fn follows_file_links_chains_and_directory_remaps() {
        let file = [("link", Some("a/b.txt")), ("a/b.txt", None)];
        assert_eq!(resolve(&file, "link"), Resolution::Path(p("a/b.txt")));
        let chain = [("a", Some("b")), ("b", Some("c")), ("c", None)];
        assert_eq!(resolve(&chain, "a"), Resolution::Path(p("c")));
        let remap = [(".vscode", Some("payload")), ("payload/tasks.json", None)];
        assert_eq!(
            resolve(&remap, ".vscode/tasks.json"),
            Resolution::Path(p("payload/tasks.json"))
        );
        assert_eq!(resolve(&[("here", Some("."))], "here"), Resolution::Root);
    }

    #[test]
    fn applies_dot_dot_to_the_physical_path() {
        let nested = [("sub/link", Some("../x")), ("x", None)];
        assert_eq!(resolve(&nested, "sub/link"), Resolution::Path(p("x")));
        // `d` points into `x/y`, so `d/..` is `x`, not the root.
        let physical = [
            ("e", Some("d/../z")),
            ("d", Some("x/y")),
            ("x/y/f", None),
            ("x/z", None),
        ];
        assert_eq!(resolve(&physical, "e"), Resolution::Path(p("x/z")));
    }

    #[test]
    fn reports_targets_outside_the_tree() {
        assert_eq!(resolve(&[("l", Some("/etc/x"))], "l"), Resolution::Outside);
        assert_eq!(
            resolve(&[("s/l", Some("../../x"))], "s/l"),
            Resolution::Outside
        );
        for target in ["C:/x", "\\\\srv\\x", ".git/config", "sub/../.GIT/x"] {
            let nodes = [("l", Some(target)), ("sub/f", None)];
            assert_eq!(resolve(&nodes, "l"), Resolution::Outside, "{target}");
        }
    }

    #[test]
    fn reports_dangling_paths() {
        assert_eq!(
            resolve(&[("l", Some("missing"))], "l"),
            Resolution::Dangling
        );
        assert_eq!(resolve(&[("f", None)], "f/x"), Resolution::Dangling);
        assert_eq!(
            resolve(&[("l", Some("f/")), ("f", None)], "l"),
            Resolution::Dangling
        );
    }

    #[test]
    fn rejects_invalid_targets() {
        let long = "a".repeat(MAX_TARGET_BYTES + 1);
        for target in ["", "a\0b", "..\\..\\x", long.as_str()] {
            assert_eq!(
                resolve(&[("l", Some(target))], "l"),
                Resolution::InvalidTarget
            );
        }
    }

    #[test]
    fn stops_cycles_and_long_chains() {
        let cycle = [("a", Some("b")), ("b", Some("a"))];
        assert_eq!(resolve(&cycle, "a"), Resolution::TooManyHops);
        // l0 -> l1 -> ... -> l{n} -> f follows n + 1 links.
        let chain = |links: usize| {
            let mut nodes: Vec<(String, Option<String>)> = (0..links)
                .map(|i| (format!("l{i}"), Some(format!("l{}", i + 1))))
                .collect();
            nodes.push((format!("l{links}"), Some("f".to_owned())));
            nodes.push(("f".to_owned(), None));
            let refs: Vec<(&str, Option<&str>)> = nodes
                .iter()
                .map(|(a, b)| (a.as_str(), b.as_deref()))
                .collect();
            resolve(&refs, "l0")
        };
        assert_eq!(chain(MAX_SYMLINK_HOPS - 1), Resolution::Path(p("f")));
        assert_eq!(chain(MAX_SYMLINK_HOPS), Resolution::TooManyHops);
    }

    #[test]
    fn indexes_a_walk_and_flags_oversized_targets() {
        let mut s = MemTreeStore::new();
        let target = s.add_blob(b"real".to_vec());
        let huge = s.add_blob(vec![b'a'; MAX_TARGET_BYTES + 1]);
        let file = s.add_blob(Vec::new());
        let entry = |name: &[u8], mode, id| RawEntry {
            name: name.to_vec(),
            mode,
            id,
        };
        let root = s.add_tree(vec![
            entry(b"link", 0o120_000, target),
            entry(b"big", 0o120_000, huge),
            entry(b"real", 0o100_644, file),
        ]);
        let tree = walk(&s, Some(&root)).expect("walk");
        let index = TreeIndex::from_walk(&s, &tree).expect("index");
        assert_eq!(index.resolve(&p("link")), Resolution::Path(p("real")));
        assert_eq!(index.resolve(&p("big")), Resolution::InvalidTarget);
    }
}
