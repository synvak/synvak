//! Per-tree X25 reference collection with blob-level memoization (ADR-0008 §2).
//!
//! Git deduplicates blobs, so one hostile `composer.json` can sit at a million
//! `**/composer.json` paths. Everything that depends only on the blob (parse,
//! matcher, string selection, tokenizing) runs once per `(blob, mode, entry)`;
//! per path, only the bounded token resolution remains, and it stops in O(1)
//! once a budget is spent.

use std::collections::{BTreeMap, BTreeSet};
use std::rc::Rc;

use synvak_db::Db;
use synvak_db::schema::{Entry, Format};

use super::tokens::tokenize;
use super::{MAX_REF_NODES, MAX_REF_TOKENS, MAX_REF_WORK_BYTES, resolve_token};
use crate::analyzers::budget::{CachedJson, JsonCache, MAX_FINDINGS};
use crate::analyzers::matcher::selected_strings;
use crate::analyzers::snapshot::TreeSnapshot;
use crate::analyzers::tree::matching_entries;
use crate::error::EngineError;
use crate::git::{Resolution, TreeStore};
use crate::parsers::{JsonDocument, JsonMode};
use crate::path::RepoPath;

type RefKey<'db> = (RepoPath, &'db str);

/// Tokens of one `(blob, mode, entry)`; `None` when they exceeded the budget.
type TokenMemo<'db, Id> = BTreeMap<(Id, JsonMode, &'db str), Option<Rc<Vec<Vec<u8>>>>>;

#[derive(Default)]
pub(super) struct ScriptRefs<'db> {
    /// `(real script path, entry id)` to the first referencing config and entry.
    pub(super) refs: BTreeMap<RefKey<'db>, (RepoPath, &'db Entry)>,
    /// Configs whose references exceeded a budget (reported fail-closed),
    /// capped at [`MAX_FINDINGS`] paths.
    pub(super) overflow: BTreeSet<RepoPath>,
    /// Set once more configs overflowed than [`Self::overflow`] retains.
    pub(super) overflow_saturated: bool,
    /// Uncached token extractions, one per distinct `(blob, mode, entry)`.
    pub(super) extractions: usize,
}

impl ScriptRefs<'_> {
    fn flag_overflow(&mut self, config: RepoPath) {
        if self.overflow.len() >= MAX_FINDINGS && !self.overflow.contains(&config) {
            self.overflow_saturated = true;
        } else {
            self.overflow.insert(config);
        }
    }
}

pub(super) fn collect_refs<'db, S: TreeStore>(
    store: &S,
    snap: &TreeSnapshot<S::Id>,
    db: &'db Db,
    cache: &mut JsonCache<S::Id>,
) -> Result<ScriptRefs<'db>, EngineError> {
    let mut out = ScriptRefs::default();
    let mut memo: TokenMemo<'db, S::Id> = BTreeMap::new();
    let mut tokens_left = MAX_REF_TOKENS;
    let mut work_bytes_left = MAX_REF_WORK_BYTES;

    let projected = snap.project_catalog_paths(db);
    for link in projected.budget_exceeded {
        out.flag_overflow(link);
    }
    let physical = snap
        .walk
        .entries
        .iter()
        .map(|w| (w.path.clone(), matching_entries(db, &w.path)));
    let virtual_entries = projected
        .paths
        .into_iter()
        .map(|p| (p.virtual_path, p.matched));

    for (config_path, matched) in physical.chain(virtual_entries) {
        let entries: Vec<&Entry> = matched
            .into_iter()
            .filter(|e| {
                !e.script_ref_fields.is_empty() && matches!(e.format, Format::Json | Format::Jsonc)
            })
            .collect();
        if entries.is_empty() {
            continue;
        }
        let Some(file) = snap.resolve_file(&config_path) else {
            // An unknown target is never "no config" (no delegated fail-closed).
            if matches!(
                snap.index.resolve(&config_path),
                Resolution::TooManyHops
                    | Resolution::Unanalyzed
                    | Resolution::CaseAmbiguous
                    | Resolution::EntersGitlink
            ) {
                out.flag_overflow(config_path);
            }
            continue;
        };
        let mode = if entries.iter().any(|e| e.format == Format::Jsonc) {
            JsonMode::Jsonc
        } else {
            JsonMode::Json
        };
        // Never delegate fail-closed to `analyze_tree`: if a trigger-capable
        // config cannot be parsed, X25 must record overflow directly.
        let CachedJson::Parsed(doc) = cache.get_or_parse(store, &file.id, mode)? else {
            out.flag_overflow(config_path);
            continue;
        };
        'entries: for entry in entries {
            let key = (file.id.clone(), mode, entry.id.as_str());
            let tokens = if let Some(cached) = memo.get(&key) {
                cached.clone()
            } else {
                out.extractions += 1;
                let fresh = extract_tokens(cache, &file.id, mode, entry, &doc, tokens_left);
                memo.insert(key, fresh.clone());
                fresh
            };
            let Some(tokens) = tokens else {
                out.flag_overflow(config_path.clone());
                break 'entries;
            };
            for token in tokens.iter() {
                // O(1) per remaining path once the token or byte budget is spent.
                if tokens_left == 0 || work_bytes_left == 0 {
                    out.flag_overflow(config_path.clone());
                    break 'entries;
                }
                tokens_left -= 1;
                let Ok(scripts) = resolve_token(snap, &config_path, token, &mut work_bytes_left)
                else {
                    out.flag_overflow(config_path.clone());
                    break 'entries;
                };
                for script in scripts {
                    let key = (script, entry.id.as_str());
                    if out.refs.contains_key(&key) {
                        continue;
                    }
                    if out.refs.len() >= MAX_REF_NODES {
                        out.flag_overflow(config_path.clone());
                        break 'entries;
                    }
                    out.refs.insert(key, (config_path.clone(), entry));
                }
            }
        }
    }
    Ok(out)
}

/// Tokenizes the script-reference strings of `entry` in `doc` (parsed from
/// `(id, mode)`), or `Some(empty)` when the config does not hold the trigger.
/// Returns `None` once more than `limit` tokens would be materialized.
fn extract_tokens<Id: Clone + Ord>(
    cache: &mut JsonCache<Id>,
    id: &Id,
    mode: JsonMode,
    entry: &Entry,
    doc: &JsonDocument,
    limit: usize,
) -> Option<Rc<Vec<Vec<u8>>>> {
    // Only a config that actually holds the trigger makes its references
    // executable.
    if !cache.matches_entry(id, mode, entry, &doc.root) {
        return Some(Rc::new(Vec::new()));
    }
    let mut strings = Vec::new();
    for selector in &entry.script_ref_fields {
        selected_strings(&doc.root, selector, &mut strings);
    }
    let mut tokens = Vec::new();
    for s in strings {
        tokens.extend(tokenize(s, limit.checked_sub(tokens.len())?)?);
    }
    Some(Rc::new(tokens))
}

#[cfg(test)]
mod tests {
    use synvak_db::Db;

    use super::collect_refs;
    use crate::analyzers::budget::{JsonCache, MAX_FINDINGS};
    use crate::analyzers::snapshot::TreeSnapshot;
    use crate::git::{MemId, MemTreeStore, RawEntry};

    /// `dirs` directories each holding `composer.json` -> the same blob.
    fn shared_composer(store: &mut MemTreeStore, doc: &str, dirs: usize) -> MemId {
        let blob = store.add_blob(doc.as_bytes().to_vec());
        let leaf = store.add_tree(vec![RawEntry {
            name: b"composer.json".to_vec(),
            mode: 0o100_644,
            id: blob,
        }]);
        let entries = (0..dirs)
            .map(|i| RawEntry {
                name: format!("d{i:05}").into_bytes(),
                mode: 0o040_000,
                id: leaf,
            })
            .collect();
        store.add_tree(entries)
    }

    #[test]
    fn shared_blob_is_tokenized_once_and_overflow_is_capped() {
        let db = Db::embedded().expect("db");
        let mut store = MemTreeStore::new();
        let tokens = "a ".repeat(40_000);
        let doc = format!(r#"{{"scripts":{{"post-install-cmd":"{tokens}"}}}}"#);
        let root = shared_composer(&mut store, &doc, MAX_FINDINGS + 10);
        let snap = TreeSnapshot::read(&store, Some(&root)).expect("snapshot");
        let mut cache = JsonCache::new();

        let refs = collect_refs(&store, &snap, db, &mut cache).expect("refs");

        assert_eq!(refs.extractions, 1, "one blob, one entry: one extraction");
        assert_eq!(cache.matcher_evaluations(), 1);
        assert_eq!(refs.overflow.len(), MAX_FINDINGS);
        assert!(refs.overflow_saturated);
    }

    #[test]
    fn shared_blob_within_budget_still_resolves_references() {
        let db = Db::embedded().expect("db");
        let mut store = MemTreeStore::new();
        let doc = r#"{"scripts":{"post-install-cmd":"sh composer.json"}}"#;
        let root = shared_composer(&mut store, doc, 3);
        let snap = TreeSnapshot::read(&store, Some(&root)).expect("snapshot");
        let mut cache = JsonCache::new();

        let refs = collect_refs(&store, &snap, db, &mut cache).expect("refs");

        assert_eq!(refs.extractions, 1);
        assert!(refs.overflow.is_empty());
        assert_eq!(refs.refs.len(), 3, "each config resolves its own sibling");
    }
}
