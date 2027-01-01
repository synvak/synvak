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

mod collect;
mod roots;
mod tokens;

use std::collections::BTreeSet;

use synvak_db::Db;

use self::collect::collect_refs;
use self::roots::{expand_separators, strip_root_prefix};
use self::tokens::join_normalized;
use super::budget::JsonCache;
use super::signals::{
    SVK_AUTORUN_MATCH, SVK_UNANALYZED_FILE, SVK_UNANALYZED_TREE_ENTRY, entry_severity, signal_id,
};
use super::snapshot::TreeSnapshot;
use crate::error::EngineError;
use crate::finding::{Finding, Severity};
use crate::git::{MAX_TARGET_BYTES, Resolution, ResolveBudget, TreeStore};
use crate::path::RepoPath;

/// Most distinct `(script, entry)` references collected from one tree (ADR-0008 §5).
pub const MAX_REF_NODES: usize = 1024;

/// Most command tokens examined in one tree, so a hostile config cannot turn
/// lookups into a CPU sink.
pub const MAX_REF_TOKENS: usize = 16_384;

/// Maximum cumulative path-resolution bytes processed across X25 token lookups
/// per tree before failing closed with `SVK9002` (ADR-0008 §2).
pub const MAX_REF_WORK_BYTES: usize = 262_144;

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
    let mut base_resolve = ResolveBudget::new();
    let mut head_resolve = ResolveBudget::new();
    indirection_findings_with_caches(
        store,
        base,
        head,
        db,
        &mut base_cache,
        &mut head_cache,
        &mut base_resolve,
        &mut head_resolve,
    )
}

/// Same as [`indirection_findings`], reusing per-tree [`JsonCache`] and
/// [`ResolveBudget`] instances so `base` and `head` budgets stay decoupled.
#[allow(clippy::too_many_arguments)]
pub(crate) fn indirection_findings_with_caches<S: TreeStore>(
    store: &S,
    base: Option<&TreeSnapshot<S::Id>>,
    head: &TreeSnapshot<S::Id>,
    db: &Db,
    base_cache: &mut JsonCache<S::Id>,
    head_cache: &mut JsonCache<S::Id>,
    base_resolve: &mut ResolveBudget,
    head_resolve: &mut ResolveBudget,
) -> Result<BTreeSet<Finding>, EngineError> {
    let head_refs = collect_refs(store, head, db, head_cache, head_resolve)?;
    let base_refs = base
        .map(|b| collect_refs(store, b, db, base_cache, base_resolve))
        .transpose()?;

    let mut findings = head_refs.unparsed;
    // Never subtract overflow in `diff`: scripts past the budget were not
    // inspected, so an unchanged config cannot prove its targets are unchanged.
    for (config, &sev) in &head_refs.overflow.paths {
        findings.insert(finding(
            sev,
            SVK_UNANALYZED_FILE,
            config.clone(),
            None,
            "local script references exceed analysis budget",
            None,
        ));
    }
    // Overflowed configs past the retained cap still fail closed, once.
    if let Some(sev) = head_refs.overflow.saturated {
        findings.insert(finding(
            sev,
            SVK_UNANALYZED_FILE,
            RepoPath::new(b"<repository>".to_vec())?,
            None,
            "local script reference overflow exceeds reporting budget",
            None,
        ));
    }
    // Scripts inside gitlinks (submodules) are never walked: sticky `SVK9003`.
    for (config, &sev) in &head_refs.gitlink_refs.paths {
        findings.insert(finding(
            sev,
            SVK_UNANALYZED_TREE_ENTRY,
            config.clone(),
            None,
            "local script reference enters a gitlink; contents unanalyzed",
            None,
        ));
    }
    if let Some(sev) = head_refs.gitlink_refs.saturated {
        findings.insert(finding(
            sev,
            SVK_UNANALYZED_TREE_ENTRY,
            RepoPath::new(b"<repository>".to_vec())?,
            None,
            "gitlink script reference overflow exceeds reporting budget",
            None,
        ));
    }
    for (key, (config, entry)) in &head_refs.refs {
        let unchanged = match (base, &base_refs) {
            (Some(b), Some(br)) => {
                br.refs.contains_key(key)
                    && matches!(
                        (
                            b.resolve_file_with_budget(&key.0, base_resolve),
                            head.resolve_file_with_budget(&key.0, head_resolve),
                        ),
                        // Mode changes (e.g. `100644` -> `100755`) can turn a
                        // dormant referenced script into an executable one.
                        (Some(be), Some(he)) if be.id == he.id && be.kind == he.kind
                    )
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

/// Why resolving one command token failed closed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum TokenResolveError {
    /// Budget exhausted, hop cap reached, or case-ambiguous target (`SVK9002`).
    Overflow,
    /// Path continues into a gitlink whose submodule contents are unanalyzed (`SVK9003`).
    Gitlink,
}

/// Returns the real paths of the files `token` names, relative to the
/// config's directory and each of its ancestors (or repository root when a
/// project-root variable prefix was stripped), alongside any fail-closed error
/// encountered along the way so lexical/physical targets are never dropped when
/// the other resolution fails.
fn resolve_token<Id: Clone + Ord>(
    snap: &TreeSnapshot<Id>,
    config: &RepoPath,
    token: &[u8],
    work_bytes_left: &mut usize,
    resolve_budget: &mut ResolveBudget,
) -> (Vec<RepoPath>, Option<TokenResolveError>) {
    let Some(token) = expand_separators(token, work_bytes_left) else {
        return (Vec::new(), Some(TokenResolveError::Overflow));
    };
    let (token, root_prefixed) = strip_root_prefix(&token);
    let base_cost = token.len().max(1);
    if base_cost > *work_bytes_left {
        *work_bytes_left = 0;
        return (Vec::new(), Some(TokenResolveError::Overflow));
    }
    *work_bytes_left -= base_cost;
    // Redundant slashes after a root variable (`${workspaceFolder}//x.sh`)
    // still point inside the repository; bare leading slashes are host-absolute.
    let token = if root_prefixed {
        let start = token
            .iter()
            .position(|&b| !matches!(b, b'/' | b'\\'))
            .unwrap_or(token.len());
        &token[start..]
    } else {
        token
    };
    if token.is_empty()
        || token.len() > MAX_TARGET_BYTES
        || token.contains(&0)
        || (!root_prefixed && token.starts_with(b"/"))
    {
        return (Vec::new(), None);
    }
    // `\` is a separator for cmd.exe; treating it as `/` over-approximates
    // (including `"\scripts\x.cmd"` produced after splitting `"${workspaceFolder}"\scripts\x.cmd`).
    let token: Vec<u8> = token
        .iter()
        .map(|&b| if b == b'\\' { b'/' } else { b })
        .collect();

    let mut found = Vec::new();
    let mut err = None;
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
            return (found, Some(TokenResolveError::Overflow));
        }
        *work_bytes_left -= step_cost;
        let mut candidate = Vec::with_capacity(dir.len() + 1 + token.len());
        if !dir.is_empty() {
            candidate.extend_from_slice(dir);
            candidate.push(b'/');
        }
        candidate.extend_from_slice(&token);
        // Union physical resolution (`sh link/../evil.sh`) with lexical
        // normalization (`node evil.js/`, `node evil.js/.`, `node link/../evil.js`,
        // `sh node_modules/../evil.sh`) without short-circuiting on error so
        // `node vendor/x/../../evil.js` reports both the gitlink and `evil.js`.
        if let Err(e) = record_resolution(
            snap,
            snap.index
                .resolve_raw_with_budget(&candidate, resolve_budget),
            &mut found,
        ) {
            merge_resolve_error(&mut err, e);
        }
        if let Some(lexical) = join_normalized(dir, &token)
            && lexical.as_bytes() != candidate.as_slice()
            && let Err(e) = record_resolution(
                snap,
                snap.index.resolve_with_budget(&lexical, resolve_budget),
                &mut found,
            )
        {
            merge_resolve_error(&mut err, e);
        }
        if dir.is_empty() {
            return (found, err);
        }
    }
}

fn merge_resolve_error(slot: &mut Option<TokenResolveError>, next: TokenResolveError) {
    if *slot != Some(TokenResolveError::Overflow) {
        *slot = Some(next);
    }
}

fn record_resolution<Id: Clone + Ord>(
    snap: &TreeSnapshot<Id>,
    res: Resolution,
    found: &mut Vec<RepoPath>,
) -> Result<(), TokenResolveError> {
    match res {
        Resolution::Path(real) | Resolution::CaseFolded(real) => {
            if let Some(file) = snap.entry(&real).filter(|e| e.kind.is_checkout_file())
                && !found.contains(&file.path)
            {
                found.push(file.path.clone());
            }
            Ok(())
        }
        Resolution::Unanalyzed | Resolution::TooManyHops | Resolution::CaseAmbiguous => {
            Err(TokenResolveError::Overflow)
        }
        Resolution::EntersGitlink => Err(TokenResolveError::Gitlink),
        Resolution::Root
        | Resolution::Outside
        | Resolution::Dangling
        | Resolution::InvalidTarget => Ok(()),
    }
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
        command: None,
    }
}
