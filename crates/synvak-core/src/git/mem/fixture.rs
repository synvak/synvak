//! Fixture-case tree construction for [`MemTreeStore`].

use std::cmp::Reverse;
use std::collections::BTreeMap;

use synvak_db::fixture::{FileMode, FixtureFile};

use super::{MemId, MemTreeStore};
use crate::git::store::{MODE_EXECUTABLE, MODE_REGULAR, MODE_SYMLINK, MODE_TREE, RawEntry};

impl MemTreeStore {
    pub(super) fn insert_fixture_tree<'a>(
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
