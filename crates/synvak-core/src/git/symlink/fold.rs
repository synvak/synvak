//! ASCII case-folding fallback index for [`TreeIndex`] (X6 on case-insensitive hosts).
//!
//! Default macOS (APFS) and Windows (NTFS) filesystems resolve `PAYLOAD` to an
//! existing `payload/`, so a link that is dangling byte-for-byte can still
//! reach catalog content on a real checkout. Only ASCII is folded, which keeps
//! the lookup locale-independent and deterministic (ADR-0006).

use std::collections::{BTreeMap, BTreeSet};

use super::TreeIndex;
use crate::git::MAX_SEGMENT_BYTES;

/// Parent directory bytes to ASCII-lowercased name to the set of real names
/// in that parent. The parent is stored once per directory, not per entry.
pub(super) type FoldMap = BTreeMap<Vec<u8>, BTreeMap<Vec<u8>, BTreeSet<Vec<u8>>>>;

/// Outcome of folding one missing path component.
pub(super) enum Fold<'a> {
    /// No entry in the parent matches the component case-insensitively.
    None,
    /// Exactly one real name matches.
    One(&'a [u8]),
    /// Several real names match (e.g. both `payload/` and `Payload/`).
    Many,
}

impl TreeIndex {
    /// Records `path`'s last component under its parent for case folding.
    pub(super) fn register_fold(&mut self, path: &[u8]) {
        let (parent, name) = split_last(path);
        if let Some(by_name) = self.folded.get_mut(parent) {
            insert_folded(by_name, name);
        } else {
            let mut by_name = BTreeMap::new();
            insert_folded(&mut by_name, name);
            self.folded.insert(parent.to_vec(), by_name);
        }
    }

    /// Looks up `name` inside `parent` ignoring ASCII case.
    pub(super) fn fold(&self, parent: &[u8], name: &[u8]) -> Fold<'_> {
        let Some(by_name) = self.folded.get(parent) else {
            return Fold::None;
        };
        let names = if name.len() <= MAX_SEGMENT_BYTES {
            let mut lower = [0u8; MAX_SEGMENT_BYTES];
            for (dst, &src) in lower.iter_mut().zip(name) {
                *dst = src.to_ascii_lowercase();
            }
            by_name.get(&lower[..name.len()])
        } else {
            let lower = name.to_ascii_lowercase();
            by_name.get(lower.as_slice())
        };
        let Some(names) = names else {
            return Fold::None;
        };
        let mut iter = names.iter();
        match (iter.next(), iter.next()) {
            (Some(one), None) => Fold::One(one),
            (Some(_), Some(_)) => Fold::Many,
            (None, _) => Fold::None,
        }
    }

    /// Precomputes every entry path sharing an ASCII-lowercased name in the
    /// same parent with at least one directory (`dirs` or `too_deep`).
    ///
    /// On case-insensitive hosts (macOS APFS, Windows NTFS), colliding
    /// directories merge or overwrite siblings, so traversing any of these
    /// paths must fail closed with [`super::Resolution::CaseAmbiguous`].
    pub(super) fn compute_ambiguous_dirs(&mut self) {
        self.ambiguous_dirs.clear();
        for (parent, by_name) in &self.folded {
            for names in by_name.values() {
                if names.len() < 2 {
                    continue;
                }
                let full_paths: Vec<Vec<u8>> = names
                    .iter()
                    .map(|name| {
                        let mut full = Vec::with_capacity(parent.len() + 1 + name.len());
                        if !parent.is_empty() {
                            full.extend_from_slice(parent);
                            full.push(b'/');
                        }
                        full.extend_from_slice(name);
                        full
                    })
                    .collect();
                if full_paths
                    .iter()
                    .any(|p| self.dirs.contains(p) || self.too_deep.contains(p))
                {
                    self.ambiguous_dirs.extend(full_paths);
                }
            }
        }
    }

    /// Returns all entry paths participating in a directory-level ASCII case
    /// collision (e.g. `payload` and `Payload`), sorted deterministically.
    pub(crate) fn ambiguous_dirs(&self) -> impl Iterator<Item = &[u8]> {
        self.ambiguous_dirs.iter().map(Vec::as_slice)
    }

    /// Returns `true` when `key` is a walked entry, directory, or skipped
    /// too-deep directory, i.e. exact lookup needs no folding.
    pub(super) fn exists(&self, key: &[u8]) -> bool {
        self.nodes.contains_key(key) || self.dirs.contains(key) || self.too_deep.contains(key)
    }
}

fn insert_folded(by_name: &mut BTreeMap<Vec<u8>, BTreeSet<Vec<u8>>>, name: &[u8]) {
    if name.len() <= MAX_SEGMENT_BYTES {
        let mut lower = [0u8; MAX_SEGMENT_BYTES];
        for (dst, &src) in lower.iter_mut().zip(name) {
            *dst = src.to_ascii_lowercase();
        }
        let lower = &lower[..name.len()];
        if let Some(names) = by_name.get_mut(lower) {
            names.insert(name.to_vec());
            return;
        }
        let mut names = BTreeSet::new();
        names.insert(name.to_vec());
        by_name.insert(lower.to_vec(), names);
    } else {
        by_name
            .entry(name.to_ascii_lowercase())
            .or_default()
            .insert(name.to_vec());
    }
}

fn split_last(path: &[u8]) -> (&[u8], &[u8]) {
    match path.iter().rposition(|&b| b == b'/') {
        Some(i) => (&path[..i], &path[i + 1..]),
        None => (&[], path),
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use crate::git::{
        MAX_NESTING_DEPTH, MAX_PATH_BYTES, MAX_SEGMENT_BYTES, Node, Resolution, TreeIndex,
    };
    use crate::path::RepoPath;

    fn p(path: &str) -> RepoPath {
        RepoPath::new(path.as_bytes().to_vec()).expect("valid path")
    }

    #[test]
    fn fold_shares_one_parent_per_directory_at_worst_case_acceptance() {
        let segment = "d".repeat(60);
        assert!(segment.len() <= MAX_SEGMENT_BYTES);
        let segments = 50usize;
        assert!(segments < MAX_NESTING_DEPTH);
        let deepest = vec![segment; segments].join("/");
        assert!(deepest.len() <= MAX_PATH_BYTES);
        assert_eq!(deepest.split('/').count(), segments);

        let mut nodes = Vec::new();
        for i in 0..1_998 {
            let path = format!("{deepest}/entry_{i:04}");
            assert!(path.len() <= MAX_PATH_BYTES);
            nodes.push((p(&path), Node::Leaf));
        }
        nodes.push((p(&format!("{deepest}/collide")), Node::Leaf));
        nodes.push((p(&format!("{deepest}/COLLIDE")), Node::Leaf));
        let index = TreeIndex::new(nodes);

        // Parent paths are stored once per directory, not copied per entry.
        assert_eq!(index.folded.len(), 51);
        assert_eq!(
            index.folded.get(deepest.as_bytes()).map(BTreeMap::len),
            Some(1_999)
        );
        let parent_bytes: usize = index.folded.keys().map(Vec::len).sum();
        assert!(
            parent_bytes <= 100_000,
            "parent keys must not copy per entry: {parent_bytes} bytes"
        );
        for i in 0..1_998 {
            let query = p(&format!("{deepest}/ENTRY_{i:04}"));
            let real = p(&format!("{deepest}/entry_{i:04}"));
            assert_eq!(index.resolve(&query), Resolution::CaseFolded(real));
        }
        assert_eq!(
            index.resolve(&p(&format!("{deepest}/Collide"))),
            Resolution::CaseAmbiguous
        );
        assert_eq!(
            index.resolve(&p(&format!("{deepest}/collide"))),
            Resolution::Path(p(&format!("{deepest}/collide")))
        );

        let long_name = "a".repeat(MAX_SEGMENT_BYTES + 45);
        let long = TreeIndex::new([(p(&format!("dir/{long_name}")), Node::Leaf)]);
        let upper = "A".repeat(MAX_SEGMENT_BYTES + 45);
        assert_eq!(
            long.resolve(&p(&format!("dir/{upper}"))),
            Resolution::CaseFolded(p(&format!("dir/{long_name}")))
        );
    }
}
