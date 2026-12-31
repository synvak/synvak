//! ASCII case-folding fallback index for [`TreeIndex`] (X6 on case-insensitive hosts).
//!
//! Default macOS (APFS) and Windows (NTFS) filesystems resolve `PAYLOAD` to an
//! existing `payload/`, so a link that is dangling byte-for-byte can still
//! reach catalog content on a real checkout. Only ASCII is folded, which keeps
//! the lookup locale-independent and deterministic (ADR-0006).

use std::cmp::Ordering;
use std::collections::{BTreeMap, BTreeSet};

use super::TreeIndex;
use crate::git::MAX_SEGMENT_BYTES;

/// Interned parent paths plus a flat sorted entry table: each parent is stored
/// once and many one-entry directories allocate no inner map.
#[derive(Clone, Debug, Default)]
pub(super) struct FoldMap {
    parents: BTreeMap<Vec<u8>, u32>,
    raw: Vec<RawFold>,
    entries: Vec<FoldEntry>,
}

#[derive(Clone, Debug)]
struct RawFold {
    parent_id: u32,
    name: Vec<u8>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct FoldEntry {
    parent_id: u32,
    lower: Vec<u8>,
    names: FoldValue,
}

#[derive(Clone, Debug, PartialEq, Eq)]
enum FoldValue {
    Same,
    One(Vec<u8>),
    Many(BTreeSet<Vec<u8>>),
}

impl PartialEq for FoldMap {
    fn eq(&self, other: &Self) -> bool {
        self.parents.len() == other.parents.len()
            && self.entries.len() == other.entries.len()
            && self.parents.iter().all(|(parent, id)| {
                let Some(other_id) = other.parents.get(parent) else {
                    return false;
                };
                let a = self.entries_for(*id);
                let b = other.entries_for(*other_id);
                a.len() == b.len()
                    && a.iter()
                        .zip(b)
                        .all(|(x, y)| x.lower == y.lower && x.names == y.names)
            })
    }
}

impl Eq for FoldMap {}

impl FoldMap {
    fn register(&mut self, parent: &[u8], name: &[u8]) {
        let parent_id = if let Some(&id) = self.parents.get(parent) {
            id
        } else {
            let id = u32::try_from(self.parents.len()).unwrap_or(u32::MAX);
            self.parents.insert(parent.to_vec(), id);
            id
        };
        let name = name.to_vec();
        self.raw.push(RawFold { parent_id, name });
    }

    fn finalize(&mut self) {
        if self.raw.is_empty() {
            return;
        }
        self.raw.sort_by(|a, b| {
            a.parent_id
                .cmp(&b.parent_id)
                .then_with(|| cmp_lower(&a.name, &b.name))
        });
        let raw = std::mem::take(&mut self.raw);
        let mut entries = Vec::with_capacity(raw.len());
        let mut iter = raw.into_iter().peekable();
        while let Some(first) = iter.next() {
            let parent_id = first.parent_id;
            let has_same = iter.peek().is_some_and(|next| {
                next.parent_id == parent_id && cmp_lower(&next.name, &first.name) == Ordering::Equal
            });
            if !has_same {
                let (lower, names) = if first.name.iter().any(|&b| b.is_ascii_uppercase()) {
                    (ascii_lower(&first.name), FoldValue::One(first.name))
                } else {
                    (first.name, FoldValue::Same)
                };
                entries.push(FoldEntry {
                    parent_id,
                    lower,
                    names,
                });
                continue;
            }
            let lower = ascii_lower(&first.name);
            let mut set = BTreeSet::new();
            set.insert(first.name);
            while let Some(next) = iter.peek() {
                if next.parent_id != parent_id
                    || cmp_name_to_lower(&next.name, &lower) != Ordering::Equal
                {
                    break;
                }
                if let Some(next) = iter.next() {
                    set.insert(next.name);
                }
            }
            let names = if set.len() == 1 {
                match set.into_iter().next() {
                    Some(only) if only == lower => FoldValue::Same,
                    Some(only) => FoldValue::One(only),
                    None => continue,
                }
            } else {
                FoldValue::Many(set)
            };
            entries.push(FoldEntry {
                parent_id,
                lower,
                names,
            });
        }
        self.entries = entries;
    }

    fn entries_for(&self, parent_id: u32) -> &[FoldEntry] {
        let start = self.entries.partition_point(|e| e.parent_id < parent_id);
        let end = start + self.entries[start..].partition_point(|e| e.parent_id == parent_id);
        &self.entries[start..end]
    }

    fn find_entry(&self, parent_id: u32, lower: &[u8]) -> Option<&FoldEntry> {
        let index = self
            .entries
            .binary_search_by(|entry| {
                entry
                    .parent_id
                    .cmp(&parent_id)
                    .then_with(|| entry.lower.as_slice().cmp(lower))
            })
            .ok()?;
        self.entries.get(index)
    }

    fn fold(&self, parent: &[u8], name: &[u8]) -> Fold<'_> {
        let Some(&parent_id) = self.parents.get(parent) else {
            return Fold::None;
        };
        let entry = if name.len() <= MAX_SEGMENT_BYTES {
            let mut lower = [0u8; MAX_SEGMENT_BYTES];
            for (dst, &src) in lower.iter_mut().zip(name) {
                *dst = src.to_ascii_lowercase();
            }
            self.find_entry(parent_id, &lower[..name.len()])
        } else {
            let lower = name.to_ascii_lowercase();
            self.find_entry(parent_id, lower.as_slice())
        };
        let Some(entry) = entry else {
            return Fold::None;
        };
        match &entry.names {
            FoldValue::Same => Fold::One(&entry.lower),
            FoldValue::One(real) => Fold::One(real),
            FoldValue::Many(_) => Fold::Many,
        }
    }
}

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
        self.folded.register(parent, name);
    }

    /// Looks up `name` inside `parent` ignoring ASCII case.
    pub(super) fn fold(&self, parent: &[u8], name: &[u8]) -> Fold<'_> {
        self.folded.fold(parent, name)
    }

    /// Precomputes every entry path sharing an ASCII-lowercased name in the
    /// same parent with at least one directory (`dirs` or `too_deep`).
    ///
    /// On case-insensitive hosts (macOS APFS, Windows NTFS), colliding
    /// directories merge or overwrite siblings, so traversing any of these
    /// paths must fail closed with [`super::Resolution::CaseAmbiguous`].
    pub(super) fn compute_ambiguous_dirs(&mut self) {
        self.folded.finalize();
        self.ambiguous_dirs.clear();
        for (parent, &id) in &self.folded.parents {
            for entry in self.folded.entries_for(id) {
                let FoldValue::Many(names) = &entry.names else {
                    continue;
                };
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

fn lower_bytes(bytes: &[u8]) -> impl Iterator<Item = u8> + '_ {
    bytes.iter().map(|&b| b.to_ascii_lowercase())
}

fn ascii_lower(name: &[u8]) -> Vec<u8> {
    lower_bytes(name).collect()
}

fn cmp_lower(a: &[u8], b: &[u8]) -> Ordering {
    lower_bytes(a).cmp(lower_bytes(b))
}

fn cmp_name_to_lower(name: &[u8], lower: &[u8]) -> Ordering {
    lower_bytes(name).cmp(lower.iter().copied())
}

fn split_last(path: &[u8]) -> (&[u8], &[u8]) {
    match path.iter().rposition(|&b| b == b'/') {
        Some(i) => (&path[..i], &path[i + 1..]),
        None => (&[], path),
    }
}

#[cfg(test)]
mod tests {
    use crate::git::{MAX_PATH_BYTES, MAX_SEGMENT_BYTES, Node, Resolution, TreeIndex};
    use crate::path::RepoPath;

    fn p(path: &str) -> RepoPath {
        RepoPath::new(path.as_bytes().to_vec()).expect("valid path")
    }

    #[test]
    fn fold_one_large_parent_shares_parent_and_keeps_ambiguity() {
        let segment = "d".repeat(60);
        assert!(segment.len() <= MAX_SEGMENT_BYTES);
        let deepest = vec![segment; 50].join("/");
        assert!(deepest.len() <= MAX_PATH_BYTES);
        let mut nodes: Vec<_> = (0..1_998)
            .map(|i| (p(&format!("{deepest}/entry_{i:04}")), Node::Leaf))
            .collect();
        nodes.push((p(&format!("{deepest}/collide")), Node::Leaf));
        nodes.push((p(&format!("{deepest}/COLLIDE")), Node::Leaf));
        let index = TreeIndex::new(nodes);
        assert_eq!(index.folded.parents.len(), 51);
        assert_eq!(index.folded.entries.len(), 2_049);
        let id = *index.folded.parents.get(deepest.as_bytes()).expect("id");
        assert_eq!(index.folded.entries_for(id).len(), 1_999);
        assert!(index.folded.parents.keys().map(Vec::len).sum::<usize>() <= 100_000);
        for i in 0..1_998 {
            let real = p(&format!("{deepest}/entry_{i:04}"));
            let query = p(&format!("{deepest}/ENTRY_{i:04}"));
            assert_eq!(index.resolve(&query), Resolution::CaseFolded(real));
        }
        let collide = format!("{deepest}/Collide");
        assert_eq!(index.resolve(&p(&collide)), Resolution::CaseAmbiguous);
        let mixed = TreeIndex::new([(p("Mixed/Case"), Node::Leaf)]);
        assert_eq!(
            mixed.resolve(&p("mixed/case")),
            Resolution::CaseFolded(p("Mixed/Case"))
        );
    }

    #[test]
    fn fold_many_one_file_directories_stores_each_parent_once() {
        let dirs = 2_000usize;
        let nodes: Vec<_> = (0..dirs)
            .map(|i| (p(&format!("d{i:05}/f")), Node::Leaf))
            .collect();
        let index = TreeIndex::new(nodes);
        assert_eq!(index.folded.parents.len(), dirs + 1);
        assert_eq!(index.folded.entries.len(), dirs * 2);
        let id = *index.folded.parents.get(b"d01234".as_slice()).expect("id");
        assert_eq!(index.folded.entries_for(id).len(), 1);
        for i in [0, dirs / 2, dirs - 1] {
            let real = p(&format!("d{i:05}/f"));
            let query = p(&format!("D{i:05}/F"));
            assert_eq!(index.resolve(&query), Resolution::CaseFolded(real));
        }
    }
}
