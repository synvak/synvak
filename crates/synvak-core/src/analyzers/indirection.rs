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

use std::collections::{BTreeMap, BTreeSet};

use synvak_db::Db;
use synvak_db::schema::{Entry, Format};

use super::budget::{CachedJson, JsonCache};
use super::matcher::{matches_json, selected_strings};
use super::signals::{SVK_AUTORUN_MATCH, SVK_UNANALYZED_FILE, entry_severity, signal_id};
use super::snapshot::TreeSnapshot;
use super::tree::matching_entries;
use crate::error::EngineError;
use crate::finding::{Finding, Severity};
use crate::git::{MAX_TARGET_BYTES, TreeStore};
use crate::parsers::JsonMode;
use crate::path::RepoPath;

/// Most distinct `(script, entry)` references collected from one tree (ADR-0008 §5).
pub const MAX_REF_NODES: usize = 1024;

/// Most command tokens examined in one tree, so a hostile config cannot turn
/// lookups into a CPU sink.
pub const MAX_REF_TOKENS: usize = 16_384;

/// Bytes that end a token. Splitting on shell operators and quotes keeps
/// `./a.sh;` or `--config=./x.js` from hiding a path.
const SEPARATORS: &[u8] = b" \t\r\n;|&()<>\"'`=";

/// VS Code task variable for the workspace folder root.
const WORKSPACE_FOLDER: &str = "${workspaceFolder}/";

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
    let mut cache = JsonCache::new();
    indirection_findings_with_cache(store, base, head, db, &mut cache)
}

/// Same as [`indirection_findings`], reusing a shared [`JsonCache`] to avoid
/// reparsing Tier 1 JSON/JSONC configs already parsed during tree analysis.
///
/// # Errors
///
/// Returns [`EngineError`] if reading a config blob from `store` fails.
pub(crate) fn indirection_findings_with_cache<S: TreeStore>(
    store: &S,
    base: Option<&TreeSnapshot<S::Id>>,
    head: &TreeSnapshot<S::Id>,
    db: &Db,
    cache: &mut JsonCache<S::Id>,
) -> Result<BTreeSet<Finding>, EngineError> {
    let head_refs = collect_refs(store, head, db, cache)?;
    let base_refs = base
        .map(|b| collect_refs(store, b, db, cache))
        .transpose()?;

    let mut findings = BTreeSet::new();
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
    for walked in &snap.walk.entries {
        let entries: Vec<&Entry> = matching_entries(db, &walked.path)
            .into_iter()
            .filter(|e| {
                !e.script_ref_fields.is_empty() && matches!(e.format, Format::Json | Format::Jsonc)
            })
            .collect();
        if entries.is_empty() {
            continue;
        }
        // Unreadable, oversized, or unparsable configs are already reported
        // fail-closed by `analyze_tree`; nothing more can be extracted here.
        let Some(file) = snap.resolve_file(&walked.path) else {
            continue;
        };
        let mode = if entries.iter().any(|e| e.format == Format::Jsonc) {
            JsonMode::Jsonc
        } else {
            JsonMode::Json
        };
        let CachedJson::Parsed(doc) = cache.get_or_parse(store, &file.id, mode)? else {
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
            for token in strings.iter().flat_map(|s| tokens(s)) {
                if tokens_left == 0 {
                    out.overflow.insert(walked.path.clone());
                    break 'entries;
                }
                tokens_left -= 1;
                for script in resolve_token(snap, &walked.path, token) {
                    let key = (script, entry.id.as_str());
                    if out.refs.contains_key(&key) {
                        continue;
                    }
                    if out.refs.len() >= MAX_REF_NODES {
                        out.overflow.insert(walked.path.clone());
                        break 'entries;
                    }
                    out.refs.insert(key, (walked.path.clone(), entry));
                }
            }
        }
    }
    Ok(out)
}

fn tokens(s: &str) -> impl Iterator<Item = &[u8]> {
    s.as_bytes()
        .split(|b| SEPARATORS.contains(b))
        .filter(|t| !t.is_empty())
}

/// Returns the real paths of the files `token` names, relative to the
/// config's directory and each of its ancestors.
fn resolve_token<Id: Clone + Ord>(
    snap: &TreeSnapshot<Id>,
    config: &RepoPath,
    token: &[u8],
) -> Vec<RepoPath> {
    let token = token
        .strip_prefix(WORKSPACE_FOLDER.as_bytes())
        .unwrap_or(token);
    if token.len() > MAX_TARGET_BYTES || token.starts_with(b"/") {
        return Vec::new();
    }
    // `\` is a separator for cmd.exe; treating it as `/` over-approximates.
    let token: Vec<u8> = token
        .iter()
        .map(|&b| if b == b'\\' { b'/' } else { b })
        .collect();

    let mut found = Vec::new();
    let mut dir: &[u8] = config.as_bytes();
    loop {
        let parent = dir.iter().rposition(|&b| b == b'/');
        dir = parent.map_or(&[][..], |i| &dir[..i]);
        if let Some(candidate) = join_normalized(dir, &token)
            && let Some(file) = snap.resolve_file(&candidate)
            && !found.contains(&file.path)
        {
            found.push(file.path.clone());
        }
        if dir.is_empty() {
            return found;
        }
    }
}

/// Joins `rel` onto `dir`, folding `.` and `..` lexically; `None` above the root.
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
            s => segments.push(s),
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
    use super::{join_normalized, tokens};

    #[test]
    fn tokens_split_on_shell_operators_and_quotes() {
        let got: Vec<&[u8]> = tokens("node ./a.js;sh 'b.sh'&&x --c=d.sh").collect();
        let want: Vec<&[u8]> = vec![b"node", b"./a.js", b"sh", b"b.sh", b"x", b"--c", b"d.sh"];
        assert_eq!(got, want);
    }

    #[test]
    fn join_normalized_folds_dots_and_rejects_escapes() {
        let p = join_normalized(b"sub/.vscode", b"../scripts/./x.sh").expect("inside");
        assert_eq!(p.as_bytes(), b"sub/scripts/x.sh");
        assert!(join_normalized(b"", b"../x.sh").is_none());
        assert!(join_normalized(b"", b".").is_none());
    }
}
