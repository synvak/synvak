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

    /// Precomputes every entry path sharing an ASCII-lowercased name in the
    /// same parent with at least one directory (`dirs` or `too_deep`).
    ///
    /// On case-insensitive hosts (macOS APFS, Windows NTFS), colliding
    /// directories merge or overwrite siblings, so traversing any of these
    /// paths must fail closed with [`super::Resolution::CaseAmbiguous`].
    pub(super) fn compute_ambiguous_dirs(&mut self) {
        self.ambiguous_dirs.clear();
        for ((parent, _), names) in &self.folded {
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

fn split_last(path: &[u8]) -> (&[u8], &[u8]) {
    match path.iter().rposition(|&b| b == b'/') {
        Some(i) => (&path[..i], &path[i + 1..]),
        None => (&[], path),
    }
}
