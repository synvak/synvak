//! Direct local script indirection (X25, level 1).
//!
//! A trigger config such as `package.json` can run a repository file
//! (`"postinstall": "node scripts/x.js"`). Editing that file is as dangerous
//! as editing the config, so a referenced script that is new, changed, or
//! newly referenced in `head` is reported under the referencing entry.
//!
//! Extraction is lexical, never a shell parse: strings under an entry's
//! `script_ref_fields` are split into tokens, and a token counts as a
//! reference when it names a file of the tree relative to the config's
//! directory or any ancestor of it. This over-approximates on purpose.

mod tokens;

use std::collections::{BTreeMap, BTreeSet};

use synvak_db::Db;
use synvak_db::schema::{Entry, Format};

use self::tokens::{strip_root_prefix, tokenize};
use super::budget::{CachedJson, JsonCache};
use super::matcher::{matches_json, selected_strings};
use super::signals::{SVK_AUTORUN_MATCH, SVK_UNANALYZED_FILE, entry_severity, signal_id};
use super::snapshot::TreeSnapshot;
use super::tree::matching_entries;
use crate::error::EngineError;
use crate::finding::{Finding, Severity};
use crate::git::{MAX_NESTING_DEPTH, MAX_TARGET_BYTES, TreeStore};
use crate::parsers::JsonMode;
use crate::path::RepoPath;

/// Most distinct `(script, entry)` references collected from one tree (ADR-0008 §5).
pub const MAX_REF_NODES: usize = 1024;

/// Most command tokens examined in one tree, so a hostile config cannot turn
/// lookups into a CPU sink.
pub const MAX_REF_TOKENS: usize = 16_384;

/// Maximum cumulative path-resolution bytes processed across X25 token lookups
/// per tree before failing closed with `SVK9002` (ADR-0008 §2).
pub const MAX_REF_WORK_BYTES: usize = 262_144;

type RefKey<'db> = (RepoPath, &'db str);

#[derive(Default)]
struct ScriptRefs<'db> {
    /// `(real script path, entry id)` to the first referencing config and entry.
    refs: BTreeMap<RefKey<'db>, (RepoPath, &'db Entry)>,
    /// Configs whose references exceeded a budget (reported fail-closed).
    overflow: BTreeSet<RepoPath>,
}

/// Reports scripts referenced by trigger configs in `head` that are new,
/// changed, or newly referenced compared with `base` (`None` for an empty tree).
///
/// # Errors
///
/// Returns [`EngineError`] if reading a config blob from `store` fails.
///
/// # Examples
///
/// ```
/// use synvak_core::analyzers::indirection::indirection_findings;
/// use synvak_core::analyzers::snapshot::TreeSnapshot;
/// use synvak_core::git::{MemTreeStore, RawEntry};
/// use synvak_db::Db;
///
/// # fn main() -> Result<(), Box<dyn std::error::Error>> {
/// let mut store = MemTreeStore::new();
/// let pkg = store.add_blob(br#"{"scripts": {"postinstall": "sh x.sh"}}"#.to_vec());
/// let script = store.add_blob(b"echo synvak-fixture".to_vec());
/// let root = store.add_tree(vec![
///     RawEntry { name: b"package.json".to_vec(), mode: 0o100_644, id: pkg },
///     RawEntry { name: b"x.sh".to_vec(), mode: 0o100_644, id: script },
/// ]);
/// let head = TreeSnapshot::read(&store, Some(&root))?;
/// let found = indirection_findings(&store, None, &head, Db::embedded()?)?;
/// assert_eq!(found.len(), 1);
/// # Ok(())
/// # }
/// ```
pub fn indirection_findings<S: TreeStore>(
    store: &S,
    base: Option<&TreeSnapshot<S::Id>>,
    head: &TreeSnapshot<S::Id>,
    db: &Db,
) -> Result<BTreeSet<Finding>, EngineError> {
    let mut base_cache = JsonCache::new();
    let mut head_cache = JsonCache::new();
    indirection_findings_with_caches(store, base, head, db, &mut base_cache, &mut head_cache)
}

/// Same as [`indirection_findings`], reusing per-tree [`JsonCache`] instances
/// so `base` and `head` parse budgets remain strictly decoupled.
///
/// # Errors
///
/// Returns [`EngineError`] if reading a config blob from `store` fails.
pub(crate) fn indirection_findings_with_caches<S: TreeStore>(
    store: &S,
    base: Option<&TreeSnapshot<S::Id>>,
    head: &TreeSnapshot<S::Id>,
    db: &Db,
    base_cache: &mut JsonCache<S::Id>,
    head_cache: &mut JsonCache<S::Id>,
) -> Result<BTreeSet<Finding>, EngineError> {
    let head_refs = collect_refs(store, head, db, head_cache)?;
    let base_refs = base
        .map(|b| collect_refs(store, b, db, base_cache))
        .transpose()?;

    let mut findings = BTreeSet::new();
    // Never subtract overflow in `diff`: scripts past the budget were not
    // inspected, so an unchanged config cannot prove its targets are unchanged.
    for config in &head_refs.overflow {
        findings.insert(finding(
            Severity::High,
            SVK_UNANALYZED_FILE,
            config.clone(),
            None,
            "local script references exceed analysis budget",
            None,
        ));
    }
    for (key, (config, entry)) in &head_refs.refs {
        let unchanged = match (base, &base_refs) {
            (Some(b), Some(br)) => {
                br.refs.contains_key(key)
                    && b.resolve_file(&key.0).map(|e| &e.id)
                        == head.resolve_file(&key.0).map(|e| &e.id)
            }
            _ => false,
        };
        if !unchanged {
            findings.insert(finding(
                entry_severity(entry),
                SVK_AUTORUN_MATCH,
                key.0.clone(),
                Some(entry.id.clone()),
                "local script referenced by an execution trigger is new or changed",
                Some(config),
            ));
        }
    }
    Ok(findings)
}

fn collect_refs<'db, S: TreeStore>(
    store: &S,
    snap: &TreeSnapshot<S::Id>,
    db: &'db Db,
    cache: &mut JsonCache<S::Id>,
) -> Result<ScriptRefs<'db>, EngineError> {
    let mut out = ScriptRefs::default();
    let mut tokens_left = MAX_REF_TOKENS;
    let mut work_bytes_left = MAX_REF_WORK_BYTES;

    let projected = snap.project_catalog_paths(db);
    out.overflow.extend(projected.budget_exceeded);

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
            out.overflow.insert(config_path);
            continue;
        };
        'entries: for entry in entries {
            // Only a config that actually holds the trigger makes its
            // references executable.
            if !entry.matchers.iter().any(|m| matches_json(m, &doc.root)) {
                continue;
            }
            let mut strings = Vec::new();
            for selector in &entry.script_ref_fields {
                selected_strings(&doc.root, selector, &mut strings);
            }
            for token in strings.iter().flat_map(|s| tokenize(s)) {
                if tokens_left == 0 {
                    out.overflow.insert(config_path.clone());
                    break 'entries;
                }
                tokens_left -= 1;
                let Ok(scripts) = resolve_token(snap, &config_path, &token, &mut work_bytes_left)
                else {
                    out.overflow.insert(config_path.clone());
                    break 'entries;
                };
                for script in scripts {
                    let key = (script, entry.id.as_str());
                    if out.refs.contains_key(&key) {
                        continue;
                    }
                    if out.refs.len() >= MAX_REF_NODES {
                        out.overflow.insert(config_path.clone());
                        break 'entries;
                    }
                    out.refs.insert(key, (config_path.clone(), entry));
                }
            }
        }
    }
    Ok(out)
}

/// Returns the real paths of the files `token` names, relative to the
/// config's directory and each of its ancestors (or repository root when a
/// project-root variable prefix was stripped). Returns `Err(())` if the
/// cumulative byte work budget is exhausted.
fn resolve_token<Id: Clone + Ord>(
    snap: &TreeSnapshot<Id>,
    config: &RepoPath,
    token: &[u8],
    work_bytes_left: &mut usize,
) -> Result<Vec<RepoPath>, ()> {
    let (token, root_prefixed) = strip_root_prefix(token);
    let base_cost = token.len().max(1);
    if base_cost > *work_bytes_left {
        *work_bytes_left = 0;
        return Err(());
    }
    *work_bytes_left -= base_cost;
    if token.is_empty() || token.len() > MAX_TARGET_BYTES || token.starts_with(b"/") {
        return Ok(Vec::new());
    }
    // `\` is a separator for cmd.exe; treating it as `/` over-approximates.
    let token: Vec<u8> = token
        .iter()
        .map(|&b| if b == b'\\' { b'/' } else { b })
        .collect();

    let mut found = Vec::new();
    let mut dir: &[u8] = if root_prefixed {
        b""
    } else {
        config.as_bytes()
    };
    loop {
        if !root_prefixed {
            let parent = dir.iter().rposition(|&b| b == b'/');
            dir = parent.map_or(&[][..], |i| &dir[..i]);
        }
        let step_cost = dir.len().saturating_add(token.len()).max(1);
        if step_cost > *work_bytes_left {
            *work_bytes_left = 0;
            return Err(());
        }
        *work_bytes_left -= step_cost;
        if let Some(candidate) = join_normalized(dir, &token)
            && let Some(file) = snap.resolve_file(&candidate)
            && !found.contains(&file.path)
        {
            found.push(file.path.clone());
        }
        if dir.is_empty() {
            return Ok(found);
        }
    }
}

/// Joins `rel` onto `dir`, folding `.` and `..` lexically; `None` above the root
/// or beyond [`MAX_NESTING_DEPTH`].
fn join_normalized(dir: &[u8], rel: &[u8]) -> Option<RepoPath> {
    let mut segments: Vec<&[u8]> = dir
        .split(|&b| b == b'/')
        .filter(|s| !s.is_empty())
        .collect();
    for seg in rel.split(|&b| b == b'/') {
        match seg {
            b"" | b"." => {}
            b".." => {
                segments.pop()?;
            }
            s => {
                segments.push(s);
                if segments.len() > MAX_NESTING_DEPTH + 1 {
                    return None;
                }
            }
        }
    }
    RepoPath::new(segments.join(&b'/')).ok()
}

fn finding(
    severity: Severity,
    svk: &'static str,
    path: RepoPath,
    db_entry_id: Option<String>,
    message: &'static str,
    config: Option<&RepoPath>,
) -> Finding {
    Finding {
        severity,
        signal_id: signal_id(svk),
        path,
        line: None,
        column: None,
        db_entry_id,
        message,
        snippet: config.map(RepoPath::to_escaped_text),
    }
}

#[cfg(test)]
mod tests {
    use super::join_normalized;

    #[test]
    fn join_normalized_folds_dots_and_rejects_escapes() {
        let p = join_normalized(b"sub/.vscode", b"../scripts/./x.sh").expect("inside");
        assert_eq!(p.as_bytes(), b"sub/scripts/x.sh");
        assert!(join_normalized(b"", b"../x.sh").is_none());
        assert!(join_normalized(b"", b".").is_none());
    }
}
