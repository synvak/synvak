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
use super::{MAX_REF_NODES, MAX_REF_TOKENS, MAX_REF_WORK_BYTES, TokenResolveError, resolve_token};
use crate::analyzers::budget::{CachedJson, JsonCache, MAX_FINDINGS};
use crate::analyzers::matcher::selected_strings;
use crate::analyzers::signals::{SVK_UNANALYZED_FILE, located_finding, unanalyzed_severity_for};
use crate::analyzers::snapshot::TreeSnapshot;
use crate::analyzers::tree::DbLookup;
use crate::analyzers::tree::gitlink::unanalyzed_severity_for_location;
use crate::error::EngineError;
use crate::finding::{Finding, Severity};
use crate::git::{EntryKind, Resolution, ResolveBudget, TreeStore};
use crate::parsers::{JsonDocument, JsonMode};
use crate::path::RepoPath;

type RefKey<'db> = (RepoPath, &'db str);

/// Tokens of one `(blob, mode, entry)`; `None` when they exceeded the budget.
type TokenMemo<'db, Id> = BTreeMap<(Id, JsonMode, &'db str), Option<Rc<Vec<Vec<u8>>>>>;

/// Bounded map of fail-closed config paths paired with max overflow severity.
#[derive(Default)]
pub(super) struct BoundedFlags {
    pub(super) paths: BTreeMap<RepoPath, Severity>,
    pub(super) saturated: Option<Severity>,
}

impl BoundedFlags {
    fn flag(&mut self, config: RepoPath, sev: Severity) {
        if let Some(existing) = self.paths.get_mut(&config) {
            *existing = (*existing).max(sev);
        } else if self.paths.len() >= MAX_FINDINGS {
            self.saturated = Some(self.saturated.map_or(sev, |cur| cur.max(sev)));
        } else {
            self.paths.insert(config, sev);
        }
    }
}

#[derive(Default)]
pub(super) struct ScriptRefs<'db> {
    /// `(real script path, entry id)` to the first referencing config and entry.
    pub(super) refs: BTreeMap<RefKey<'db>, (RepoPath, &'db Entry)>,
    /// Configs whose references exceeded a budget (reported fail-closed).
    pub(super) overflow: BoundedFlags,
    /// Configs that failed to parse (`SVK9002`), at most [`MAX_FINDINGS`].
    pub(super) unparsed: BTreeSet<Finding>,
    /// Configs whose path or referenced script enters a gitlink (`SVK9003`).
    pub(super) gitlink_refs: BoundedFlags,
    /// Uncached token extractions, one per distinct `(blob, mode, entry)`.
    pub(super) extractions: usize,
}

pub(super) fn collect_refs<'db, S: TreeStore>(
    store: &S,
    snap: &TreeSnapshot<S::Id>,
    db: &'db Db,
    cache: &mut JsonCache<S::Id>,
    resolve_budget: &mut ResolveBudget,
) -> Result<ScriptRefs<'db>, EngineError> {
    let mut out = ScriptRefs::default();
    let lookup = DbLookup::new(db);
    let mut memo: TokenMemo<'db, S::Id> = BTreeMap::new();
    let mut tokens_left = MAX_REF_TOKENS;
    let mut work_bytes_left = MAX_REF_WORK_BYTES;

    let projected = snap.project_catalog_paths(&lookup, resolve_budget);
    for link in projected.budget_exceeded {
        let sev = unanalyzed_severity_for_location(&lookup, &link, true);
        out.overflow.flag(link, sev);
    }
    for hit in projected.gitlink_hits {
        let sev = unanalyzed_severity_for_location(&lookup, &hit, true);
        out.gitlink_refs.flag(hit, sev);
    }
    let physical = snap
        .walk
        .entries
        .iter()
        .map(|w| (w.path.clone(), lookup.matching_entries(&w.path)));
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
        let all_sev = unanalyzed_severity_for(&entries);
        // O-01: resolve once and reuse the `Resolution`, preserving fail-closed
        // state whenever the target is unknown (no delegated fail-closed).
        let file = match snap.index.resolve_with_budget(&config_path, resolve_budget) {
            Resolution::Path(real) | Resolution::CaseFolded(real) => match snap.entry(&real) {
                Some(file) if file.kind.is_checkout_file() => file,
                Some(entry) if entry.kind == EntryKind::Gitlink => {
                    out.gitlink_refs.flag(config_path, all_sev);
                    continue;
                }
                _ => continue,
            },
            Resolution::TooManyHops | Resolution::Unanalyzed | Resolution::CaseAmbiguous => {
                out.overflow.flag(config_path, all_sev);
                continue;
            }
            Resolution::EntersGitlink => {
                out.gitlink_refs.flag(config_path, all_sev);
                continue;
            }
            Resolution::Root
            | Resolution::Outside
            | Resolution::Dangling
            | Resolution::InvalidTarget => continue,
        };
        let mode = if entries.iter().any(|e| e.format == Format::Jsonc) {
            JsonMode::Jsonc
        } else {
            JsonMode::Json
        };
        // Never delegate fail-closed to `analyze_tree`: if a trigger-capable
        // config cannot be parsed, X25 must record overflow directly.
        let doc = match cache.get_or_parse(store, &file.id, mode)? {
            CachedJson::Parsed(doc) => doc,
            // Same finding as `analyze_tree`, so the sink keeps only one.
            CachedJson::ParseError {
                line,
                column,
                message,
            } if out.unparsed.len() < MAX_FINDINGS => {
                out.unparsed.insert(located_finding(
                    all_sev,
                    SVK_UNANALYZED_FILE,
                    config_path,
                    Some(line),
                    Some(column),
                    message,
                    None,
                ));
                continue;
            }
            _ => {
                out.overflow.flag(config_path, all_sev);
                continue;
            }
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
                out.overflow.flag(config_path.clone(), all_sev);
                break 'entries;
            };
            for token in tokens.iter() {
                // O(1) per remaining path once the token or byte budget is spent.
                if tokens_left == 0 || work_bytes_left == 0 {
                    out.overflow.flag(config_path.clone(), all_sev);
                    break 'entries;
                }
                tokens_left -= 1;
                let (scripts, resolve_err) = resolve_token(
                    snap,
                    &config_path,
                    token,
                    &mut work_bytes_left,
                    resolve_budget,
                );
                for script in scripts {
                    let key = (script, entry.id.as_str());
                    if out.refs.contains_key(&key) {
                        continue;
                    }
                    if out.refs.len() >= MAX_REF_NODES {
                        out.overflow.flag(config_path.clone(), all_sev);
                        break 'entries;
                    }
                    out.refs.insert(key, (config_path.clone(), entry));
                }
                match resolve_err {
                    None => {}
                    Some(TokenResolveError::Overflow) => {
                        out.overflow.flag(config_path.clone(), all_sev);
                        break 'entries;
                    }
                    Some(TokenResolveError::Gitlink) => {
                        out.gitlink_refs.flag(config_path.clone(), all_sev);
                    }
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
    use crate::git::{MemId, MemTreeStore, RawEntry, ResolveBudget};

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

        let mut budget = ResolveBudget::new();
        let refs = collect_refs(&store, &snap, db, &mut cache, &mut budget).expect("refs");

        assert_eq!(refs.extractions, 1, "one blob, one entry: one extraction");
        assert_eq!(cache.matcher_evaluations(), 1);
        assert_eq!(refs.overflow.paths.len(), MAX_FINDINGS);
        assert!(refs.overflow.saturated.is_some());
    }

    #[test]
    fn shared_blob_within_budget_still_resolves_references() {
        let db = Db::embedded().expect("db");
        let mut store = MemTreeStore::new();
        let doc = r#"{"scripts":{"post-install-cmd":"sh composer.json"}}"#;
        let root = shared_composer(&mut store, doc, 3);
        let snap = TreeSnapshot::read(&store, Some(&root)).expect("snapshot");
        let mut cache = JsonCache::new();

        let mut budget = ResolveBudget::new();
        let refs = collect_refs(&store, &snap, db, &mut cache, &mut budget).expect("refs");

        assert_eq!(refs.extractions, 1);
        assert!(refs.overflow.paths.is_empty());
        assert_eq!(refs.refs.len(), 3, "each config resolves its own sibling");
    }

    #[test]
    fn o01_failed_config_link_is_resolved_once_and_flags_overflow_on_unanalyzed() {
        let db = Db::embedded().expect("db");
        let mut store = MemTreeStore::new();
        // Dangling symlink at a catalog path: `project_catalog_paths` skips it
        // because its own path matches the catalog, so only `collect_refs`
        // resolves it. One resolve = 3 exact + 3 case-fold = 6 segments (not 12).
        let target = store.add_blob(b"missing.json".to_vec());
        let vscode = store.add_tree(vec![RawEntry {
            name: b"tasks.json".to_vec(),
            mode: 0o120_000,
            id: target,
        }]);
        let root = store.add_tree(vec![RawEntry {
            name: b".vscode".to_vec(),
            mode: 0o040_000,
            id: vscode,
        }]);
        let snap = TreeSnapshot::read(&store, Some(&root)).expect("snapshot");
        let mut cache = JsonCache::new();
        let mut budget = ResolveBudget::with_limit(20);

        let refs = collect_refs(&store, &snap, db, &mut cache, &mut budget).expect("refs");
        assert!(refs.overflow.paths.is_empty());
        assert_eq!(
            budget.remaining(),
            14,
            "dangling catalog link must be resolved once (6 segments), not twice"
        );

        // With an exhausted budget, the same config link must record overflow.
        let mut empty_budget = ResolveBudget::with_limit(0);
        let refs = collect_refs(&store, &snap, db, &mut cache, &mut empty_budget).expect("refs");
        assert!(
            refs.overflow
                .paths
                .keys()
                .any(|p| p.as_bytes() == b".vscode/tasks.json"),
            "unanalyzed config link must flag overflow: {:?}",
            refs.overflow.paths
        );
    }
}
