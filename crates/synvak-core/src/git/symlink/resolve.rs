//! Iterative `stat`-like path resolution over a [`TreeIndex`].

use std::collections::VecDeque;

use super::fold::Fold;
use super::{MAX_SYMLINK_HOPS, MAX_TARGET_BYTES, Resolution, StoredNode, TreeIndex};
use crate::path::RepoPath;

/// Maximum path segments processed across symlink resolutions of one tree
/// before failing closed with [`Resolution::Unanalyzed`] (G-06, ADR-0008).
///
/// Calibrated against `torvalds/linux` (~3,800 segments) and `vercel/next.js`
/// (~1,200 segments) to leave >100x headroom on large repositories while
/// stopping symlink-segment amplification attacks in milliseconds.
pub const MAX_RESOLVE_STEPS: usize = 500_000;

/// Per-budget projection work counters, compiled only for tests.
#[cfg(test)]
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct ProjectionStats {
    pub(crate) invocations: u64,
    pub(crate) visited: u64,
    pub(crate) retained: u64,
}

/// Per-tree segment budget shared across all [`TreeIndex::resolve_with_budget`]
/// calls for one tree snapshot, keeping `base` and `head` decoupled without
/// putting interior mutability inside [`TreeIndex`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct ResolveBudget {
    remaining: usize,
    #[cfg(test)]
    pub(crate) projection: ProjectionStats,
}

impl Default for ResolveBudget {
    fn default() -> Self {
        Self::new()
    }
}

impl ResolveBudget {
    pub(crate) const fn new() -> Self {
        Self::with_limit(MAX_RESOLVE_STEPS)
    }

    pub(crate) const fn with_limit(limit: usize) -> Self {
        Self {
            remaining: limit,
            #[cfg(test)]
            projection: ProjectionStats {
                invocations: 0,
                visited: 0,
                retained: 0,
            },
        }
    }

    pub(crate) const fn is_exhausted(&self) -> bool {
        self.remaining == 0
    }

    #[cfg(test)]
    pub(crate) const fn remaining(&self) -> usize {
        self.remaining
    }

    const fn consume_one(&mut self) -> bool {
        if let Some(next) = self.remaining.checked_sub(1) {
            self.remaining = next;
            true
        } else {
            false
        }
    }
}

impl TreeIndex {
    /// Resolves `path` like `stat` would inside this tree: every symlink is
    /// followed, and `..` applies to the already-resolved (physical) path.
    ///
    /// Only when exact resolution is [`Resolution::Dangling`], a second pass
    /// folds the ASCII case of missing components, as default macOS and
    /// Windows filesystems do, and reports [`Resolution::CaseFolded`] or
    /// [`Resolution::CaseAmbiguous`]; it never changes a non-dangling result.
    /// Returns [`Resolution::Unanalyzed`] if [`MAX_RESOLVE_STEPS`] segments
    /// are exhausted.
    #[must_use]
    pub fn resolve(&self, path: &RepoPath) -> Resolution {
        let mut budget = ResolveBudget::new();
        self.resolve_with_budget(path, &mut budget)
    }

    /// Resolves `path` while charging every processed path segment against
    /// `budget`, returning [`Resolution::Unanalyzed`] once `budget` is spent.
    pub(crate) fn resolve_with_budget(
        &self,
        path: &RepoPath,
        budget: &mut ResolveBudget,
    ) -> Resolution {
        self.resolve_raw_with_budget(path.as_bytes(), budget)
    }

    /// Resolves raw POSIX-separated path bytes (which may include `.`, `..`,
    /// or empty segments) while preserving physical `..` symlink semantics.
    pub(crate) fn resolve_raw_with_budget(
        &self,
        raw: &[u8],
        budget: &mut ResolveBudget,
    ) -> Resolution {
        if budget.is_exhausted() {
            return Resolution::Unanalyzed;
        }
        if raw.contains(&0) {
            return Resolution::InvalidTarget;
        }
        match self.resolve_pass(raw, false, budget) {
            Resolution::Dangling => match self.resolve_pass(raw, true, budget) {
                Resolution::Path(real) => Resolution::CaseFolded(real),
                // Folding back to the root (`PAYLOAD/..`) is never an analyzed
                // target, so it fails closed with the ambiguous state.
                Resolution::Root => Resolution::CaseAmbiguous,
                other => other,
            },
            exact => exact,
        }
    }

    fn resolve_pass<'a>(
        &'a self,
        raw: &'a [u8],
        fold: bool,
        budget: &mut ResolveBudget,
    ) -> Resolution {
        if budget.is_exhausted() {
            return Resolution::Unanalyzed;
        }
        // Iterative (ADR-0006): segments borrow from `raw` or `self.nodes`
        // (zero per-segment heap allocations), and the physical path resolved
        // so far is maintained incrementally in `key` (O(total bytes)).
        let mut pending: VecDeque<&'a [u8]> = raw.split(|&b| b == b'/').collect();
        let mut key: Vec<u8> = Vec::with_capacity(raw.len());
        let mut seg_starts: Vec<usize> = Vec::new();
        let mut hops = 0;
        while let Some(segment) = pending.pop_front() {
            if !budget.consume_one() {
                return Resolution::Unanalyzed;
            }
            match segment {
                b"" | b"." => continue,
                b".." => {
                    let Some(start) = seg_starts.pop() else {
                        return Resolution::Outside;
                    };
                    key.truncate(start);
                    continue;
                }
                // `.git` is the checkout's metadata, never part of the walked tree.
                s if s.eq_ignore_ascii_case(b".git") => return Resolution::Outside,
                _ => {
                    seg_starts.push(key.len());
                    if !key.is_empty() {
                        key.push(b'/');
                    }
                    key.extend_from_slice(segment);
                }
            }
            // A missing component may still exist on a case-insensitive host;
            // the replacement is a real name, so later lookups stay exact.
            if fold
                && let Some(&start) = seg_starts.last()
                && !self.exists(&key)
            {
                let name_start = if start == 0 { 0 } else { start + 1 };
                match self.fold(&key[..start], &key[name_start..]) {
                    Fold::One(real) => {
                        let real = real.to_vec();
                        key.truncate(name_start);
                        key.extend_from_slice(&real);
                    }
                    Fold::Many => return Resolution::CaseAmbiguous,
                    Fold::None => {}
                }
            }
            // A component whose `(parent, lower_name)` collides with a
            // directory merges unpredictably on APFS/NTFS: fail closed before
            // exact lookup or symlink projection can pick one sibling.
            if self.ambiguous_dirs.contains(&key) {
                return Resolution::CaseAmbiguous;
            }
            // `key` grows one segment at a time, even after a link jump, so any
            // path at or below a too-deep directory passes through its key first.
            if self.too_deep.contains(&key) {
                return Resolution::Unanalyzed;
            }
            match self.nodes.get(&key) {
                Some(StoredNode::Symlink(target)) => {
                    hops += 1;
                    if hops > MAX_SYMLINK_HOPS {
                        return Resolution::TooManyHops;
                    }
                    if target.is_empty() || target.len() > MAX_TARGET_BYTES || target.contains(&0) {
                        return Resolution::InvalidTarget;
                    }
                    if is_absolute(target) {
                        return Resolution::Outside;
                    }
                    if target.contains(&b'\\') {
                        return Resolution::InvalidTarget;
                    }
                    // The target is relative to the directory holding the link.
                    if let Some(start) = seg_starts.pop() {
                        key.truncate(start);
                    }
                    for part in target.split(|&b| b == b'/').rev() {
                        pending.push_front(part);
                    }
                }
                // Counted like any link, so both constructors agree at the limit.
                Some(StoredNode::OversizedSymlink) => {
                    hops += 1;
                    if hops > MAX_SYMLINK_HOPS {
                        return Resolution::TooManyHops;
                    }
                    return Resolution::InvalidTarget;
                }
                // Never `InvalidTarget`: a budget cut is "unknown" and must not
                // compare equal between trees in `diff` (sticky fail-closed).
                Some(StoredNode::BudgetExceeded) => {
                    hops += 1;
                    if hops > MAX_SYMLINK_HOPS {
                        return Resolution::TooManyHops;
                    }
                    return Resolution::Unanalyzed;
                }
                Some(StoredNode::Gitlink) => {
                    // Git always materializes a gitlink as a real directory, so
                    // an immediate `..` (after `.`/empty segments) ascends to
                    // its parent, while any child name (`sub/x` or `sub/x/..`)
                    // enters unwalked submodule contents.
                    while matches!(pending.front().copied(), Some(b"" | b".")) {
                        if !budget.consume_one() {
                            return Resolution::Unanalyzed;
                        }
                        pending.pop_front();
                    }
                    if let Some(&next) = pending.front()
                        && next != b".."
                    {
                        return Resolution::EntersGitlink;
                    }
                }
                Some(StoredNode::Leaf) if !pending.is_empty() => return Resolution::Dangling,
                Some(StoredNode::Leaf) => {}
                None if self.dirs.contains(&key) => {}
                None => return Resolution::Dangling,
            }
        }
        if key.is_empty() {
            return Resolution::Root;
        }
        RepoPath::new(key).map_or(Resolution::Dangling, Resolution::Path)
    }
}

// Absolute on POSIX or on Windows; walked names never contain `\`, so these
// targets could never resolve inside the tree anyway.
fn is_absolute(target: &[u8]) -> bool {
    matches!(
        target,
        [b'/' | b'\\', ..] | [b'A'..=b'Z' | b'a'..=b'z', b':', ..]
    )
}

#[cfg(test)]
mod tests {
    use super::ResolveBudget;
    use crate::git::{Node, Resolution, TreeIndex};
    use crate::path::RepoPath;

    fn p(path: &str) -> RepoPath {
        RepoPath::new(path.as_bytes().to_vec()).expect("valid path")
    }

    #[test]
    fn shared_budget_fails_closed_with_unanalyzed_without_mutating_index() {
        let padded_target = format!("{}target", "./".repeat(10));
        let index = TreeIndex::new([
            (p("a"), Node::Symlink(padded_target.clone().into_bytes())),
            (p("b"), Node::Symlink(padded_target.into_bytes())),
            (p("target"), Node::Leaf),
        ]);

        // 1 segment for link name + 11 segments for target = 12 per link.
        let mut budget = ResolveBudget::with_limit(15);
        assert_eq!(
            index.resolve_with_budget(&p("a"), &mut budget),
            Resolution::Path(p("target"))
        );
        assert_eq!(budget.remaining(), 3);
        assert_eq!(
            index.resolve_with_budget(&p("b"), &mut budget),
            Resolution::Unanalyzed
        );
        assert!(budget.is_exhausted());
        // Once spent, subsequent lookups short-circuit to `Unanalyzed`.
        assert_eq!(
            index.resolve_with_budget(&p("target"), &mut budget),
            Resolution::Unanalyzed
        );

        // An independent budget (like `base` vs `head` in `diff`) is unaffected.
        let mut other = ResolveBudget::new();
        assert_eq!(
            index.resolve_with_budget(&p("b"), &mut other),
            Resolution::Path(p("target"))
        );
    }

    #[test]
    fn dangling_second_pass_fails_closed_when_budget_ends_after_exact_pass() {
        let index = TreeIndex::new([(p("Real"), Node::Leaf)]);
        // 1 segment completes the exact pass (`Dangling`), leaving 0 for case-folding.
        let mut budget = ResolveBudget::with_limit(1);
        assert_eq!(
            index.resolve_with_budget(&p("real"), &mut budget),
            Resolution::Unanalyzed
        );
    }
}
