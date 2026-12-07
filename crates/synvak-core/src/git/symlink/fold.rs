//! ASCII case-folding fallback index for [`TreeIndex`] (X6 on case-insensitive hosts).
//!
//! Default macOS (APFS) and Windows (NTFS) filesystems resolve `PAYLOAD` to an
//! existing `payload/`, so a link that is dangling byte-for-byte can still
//! reach catalog content on a real checkout. Only ASCII is folded, which keeps
//! the lookup locale-independent and deterministic (ADR-0006).

use std::collections::{BTreeMap, BTreeSet};

use super::TreeIndex;

/// `(parent, ASCII-lowercased name)` to the set of real names in `parent`.
pub(super) type FoldMap = BTreeMap<(Vec<u8>, Vec<u8>), BTreeSet<Vec<u8>>>;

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
        self.folded
            .entry((parent.to_vec(), name.to_ascii_lowercase()))
            .or_default()
            .insert(name.to_vec());
    }

    /// Looks up `name` inside `parent` ignoring ASCII case.
    pub(super) fn fold(&self, parent: &[u8], name: &[u8]) -> Fold<'_> {
        let Some(names) = self
            .folded
            .get(&(parent.to_vec(), name.to_ascii_lowercase()))
        else {
            return Fold::None;
        };
        let mut iter = names.iter();
        match (iter.next(), iter.next()) {
            (Some(one), None) => Fold::One(one),
            (Some(_), Some(_)) => Fold::Many,
            (None, _) => Fold::None,
        }
    }

    /// Returns `true` when `key` is a walked entry, directory, or skipped
    /// too-deep directory, i.e. exact lookup needs no folding.
    pub(super) fn exists(&self, key: &[u8]) -> bool {
        self.nodes.contains_key(key) || self.dirs.contains(key) || self.too_deep.contains(key)
    }
}

fn split_last(path: &[u8]) -> (&[u8], &[u8]) {
    match path.iter().rposition(|&b| b == b'/') {
        Some(i) => (&path[..i], &path[i + 1..]),
        None => (&[], path),
    }
}
