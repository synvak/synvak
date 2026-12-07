//! Iterative `stat`-like path resolution over a [`TreeIndex`].

use std::collections::VecDeque;

use super::{MAX_SYMLINK_HOPS, MAX_TARGET_BYTES, Resolution, StoredNode, TreeIndex};
use crate::path::RepoPath;

impl TreeIndex {
    /// Resolves `path` like `stat` would inside this tree: every symlink is
    /// followed, and `..` applies to the already-resolved (physical) path.
    #[must_use]
    pub fn resolve(&self, path: &RepoPath) -> Resolution {
        // Iterative (ADR-0006): segments still to visit, and the physical path
        // resolved so far maintained incrementally in `key` (O(total bytes)).
        let mut pending: VecDeque<Vec<u8>> = split(path.as_bytes()).collect();
        let mut key: Vec<u8> = Vec::with_capacity(path.as_bytes().len());
        let mut seg_starts: Vec<usize> = Vec::new();
        let mut hops = 0;
        while let Some(segment) = pending.pop_front() {
            match segment.as_slice() {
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
                    key.extend_from_slice(&segment);
                }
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
                    for part in split(target).rev() {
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

fn split(bytes: &[u8]) -> impl DoubleEndedIterator<Item = Vec<u8>> + '_ {
    bytes.split(|&b| b == b'/').map(<[u8]>::to_vec)
}
