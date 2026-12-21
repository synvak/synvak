//! Root macro loading and macro-change taint detection for unchanged nested files.

use std::collections::{BTreeMap, BTreeSet};

use super::cache::{GitAttrCache, resolve_and_parse};
use super::macros::MacroTable;
use crate::analyzers::snapshot::TreeSnapshot;
use crate::error::EngineError;
use crate::git::{ResolveBudget, TreeStore, WalkEntry};
use crate::path::RepoPath;

type Entries<'a, Id> = BTreeMap<&'a [u8], &'a WalkEntry<Id>>;

/// Unchanged non-root files whose macro uses changed meaning: their (unchanged)
/// text can no longer be assumed to override ancestors the way it did in base.
pub(super) fn macro_tainted_paths<'a, S: TreeStore>(
    store: &S,
    snap: &TreeSnapshot<S::Id>,
    head: &Entries<'a, S::Id>,
    base: &Entries<'a, S::Id>,
    changed: &BTreeSet<Vec<u8>>,
    cache: &mut GitAttrCache<S::Id>,
    resolve_budget: &mut ResolveBudget,
) -> Result<BTreeSet<&'a [u8]>, EngineError> {
    let mut out = BTreeSet::new();
    if changed.is_empty() {
        return Ok(out);
    }
    // Verdict per blob `Id`: thousands of paths sharing one big blob must not
    // rescan its rules (`O(paths * rules)`); `changed` is fixed for this call.
    let mut uses_changed: BTreeMap<S::Id, bool> = BTreeMap::new();
    for (&path, entry) in head {
        let unchanged = base
            .get(path)
            .is_some_and(|b| b.id == entry.id && b.kind == entry.kind);
        if !path.contains(&b'/') || !unchanged {
            continue;
        }
        if !entry.kind.is_checkout_file() {
            out.insert(path);
        } else if let Some(&hit) = uses_changed.get(&entry.id) {
            if hit {
                out.insert(path);
            }
        } else if let Ok((_, doc)) = resolve_and_parse(store, snap, entry, cache, resolve_budget)? {
            let hit = doc
                .rules
                .iter()
                .any(|r| !r.is_macro && r.attrs.iter().any(|a| changed.contains(&a.name)));
            uses_changed.insert(entry.id.clone(), hit);
            if hit {
                out.insert(path);
            }
        }
    }
    Ok(out)
}

/// Builds the root macro table and lists root files whose macros overflowed the cap.
pub(super) fn load_root_macros<S: TreeStore>(
    store: &S,
    snap: &TreeSnapshot<S::Id>,
    entries: &Entries<'_, S::Id>,
    cache: &mut GitAttrCache<S::Id>,
    resolve_budget: &mut ResolveBudget,
) -> Result<(MacroTable, Vec<RepoPath>), EngineError> {
    let mut macros = MacroTable::new();
    let mut overflowed = Vec::new();
    for (&path_bytes, entry) in entries {
        if path_bytes.contains(&b'/') {
            continue;
        }
        if let Ok((_, doc)) = resolve_and_parse(store, snap, entry, cache, resolve_budget)?
            && macros.merge_doc(&doc)
        {
            overflowed.push(entry.path.clone());
        }
    }
    Ok((macros, overflowed))
}
