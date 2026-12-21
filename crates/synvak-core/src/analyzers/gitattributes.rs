//! A9 `.gitattributes` review-evasion and git-driver hook analyzer (`SVK5006`).

mod cache;
mod classify;
mod macros;
mod scope;
mod suppress;

pub use self::cache::MAX_TOTAL_GITATTRIBUTES_BYTES;
pub use self::suppress::MAX_FINDINGS_PER_GITATTRIBUTES;

use std::collections::{BTreeMap, BTreeSet};
use std::rc::Rc;

use self::cache::{GitAttrCache, resolve_and_parse};
use self::classify::{DangerKind, DangerousRule};
use self::macros::MacroTable;
use self::suppress::{BaseSide, Ctx, FileOutcome, compute_outcome, dir_of, dirty_ancestor_dirs};
use super::budget::FindingSink;
use super::signals::{
    SVK_GITATTRIBUTES_EVASION, SVK_UNANALYZED_FILE, located_finding, simple_finding,
};
use super::snapshot::TreeSnapshot;
use crate::error::EngineError;
use crate::escape::EscapedText;
use crate::finding::{Finding, Severity};
use crate::git::{ResolveBudget, TreeStore, WalkEntry};
use crate::path::RepoPath;

const GITATTRIBUTES_NAME: &[u8] = b".gitattributes";

type Entries<'a, Id> = BTreeMap<&'a [u8], &'a WalkEntry<Id>>;
/// `(head blob, base blob, is_root, dirty descendants)` -> memoized per-file result.
type OutcomeMemo<Id> = BTreeMap<(Id, Option<Id>, bool, bool), Rc<FileOutcome>>;

/// Analyzes `.gitattributes` files across `base` and `head`, inserting newly
/// introduced or escalated `SVK5006` directives and sticky `SVK9002` failures
/// directly into the bounded `sink`.
///
/// # Errors
///
/// Returns [`EngineError`] if reading blobs from `store` fails.
pub(crate) fn collect_gitattributes_findings<S: TreeStore>(
    store: &S,
    base: Option<&TreeSnapshot<S::Id>>,
    head: &TreeSnapshot<S::Id>,
    base_resolve: &mut ResolveBudget,
    head_resolve: &mut ResolveBudget,
    sink: &mut FindingSink,
) -> Result<(), EngineError> {
    let mut head_cache = GitAttrCache::new();
    let mut base_cache = GitAttrCache::new();

    for skipped in &head.walk.skipped {
        if is_gitattributes_raw(&skipped.path) {
            let path = RepoPath::new(skipped.path.clone())
                .unwrap_or_else(|_| RepoPath::new(b"<invalid-path>".to_vec()).expect("valid"));
            sink.insert(simple_finding(
                Severity::High,
                SVK_UNANALYZED_FILE,
                path,
                "tier-1 .gitattributes path skipped during walk",
            ));
        }
    }

    let head_entries = collect_gitattributes_entries(head);
    if head_entries.is_empty() {
        return Ok(());
    }
    let base_entries = base.map(collect_gitattributes_entries).unwrap_or_default();

    let (head_macros, overflowed) =
        load_root_macros(store, head, &head_entries, &mut head_cache, head_resolve)?;
    for path in overflowed {
        // A dropped macro attribute is unanalyzed content: fail closed, never "unchanged".
        sink.insert(simple_finding(
            Severity::High,
            SVK_UNANALYZED_FILE,
            path,
            ".gitattributes macro definition exceeds attribute budget",
        ));
    }
    let base_macros = match base {
        Some(bs) => load_root_macros(store, bs, &base_entries, &mut base_cache, base_resolve)?.0,
        None => MacroTable::new(),
    };
    let macros_equal = head_macros == base_macros;
    let macro_names: BTreeSet<Vec<u8>> = head_macros
        .names()
        .chain(base_macros.names())
        .cloned()
        .collect();
    let ctx = Ctx {
        macro_names: &macro_names,
        macros_equal,
    };

    let tainted = macro_tainted_paths(
        store,
        head,
        &head_entries,
        &base_entries,
        &base_macros.changed_in(&head_macros),
        &mut head_cache,
        head_resolve,
    )?;
    let dirty_dirs = dirty_ancestor_dirs(&head_entries, &base_entries, &tainted);
    let mut memo: OutcomeMemo<S::Id> = BTreeMap::new();

    for (&path_bytes, head_entry) in &head_entries {
        let is_root = !path_bytes.contains(&b'/');
        let base_entry = base_entries.get(path_bytes).copied();

        // Always parse `head` first so unanalyzed/oversized `.gitattributes` emit
        // sticky `SVK9002` even when `base` had the same unparseable blob.
        let (head_blob_id, head_doc) =
            match resolve_and_parse(store, head, head_entry, &mut head_cache, head_resolve)? {
                Ok(parsed) => parsed,
                Err(finding) => {
                    sink.insert(finding);
                    continue;
                }
            };

        // Extraction is cached per `Id`; truncation must surface before any
        // fast path so `diff(T, T)` and `audit(T)` agree (unknown, never unchanged).
        let extracted = head_cache.get_or_extract(&head_blob_id, &head_doc, &head_macros, is_root);
        if extracted.truncated {
            sink.insert(simple_finding(
                Severity::High,
                SVK_UNANALYZED_FILE,
                head_entry.path.clone(),
                ".gitattributes rules exceed extraction budget",
            ));
        }
        let dirty_descendants = dirty_dirs.contains(dir_of(path_bytes));

        if let Some(be) = base_entry
            && head_entry.kind.is_checkout_file()
            && be.kind.is_checkout_file()
            && head_entry.id == be.id
            && macros_equal
            && !dirty_descendants
        {
            continue;
        }
        if extracted.rules.is_empty() {
            continue;
        }

        let base_side = match (base, base_entry) {
            (Some(bs), Some(be)) => {
                // Fail-closed: unanalyzed base never suppresses head findings.
                resolve_and_parse(store, bs, be, &mut base_cache, base_resolve)?.ok()
            }
            _ => None,
        };
        let key = (
            head_blob_id.clone(),
            base_side.as_ref().map(|(id, _)| id.clone()),
            is_root,
            dirty_descendants,
        );
        let outcome = if let Some(hit) = memo.get(&key) {
            Rc::clone(hit)
        } else {
            let base_ext = base_side.as_ref().map(|(id, doc)| {
                (
                    Rc::clone(doc),
                    base_cache.get_or_extract(id, doc, &base_macros, is_root),
                )
            });
            let side = base_ext.as_ref().map(|(doc, ext)| BaseSide {
                doc,
                rules: &ext.rules,
            });
            let computed = Rc::new(compute_outcome(
                &head_doc,
                &extracted.rules,
                side.as_ref(),
                dirty_descendants,
                &ctx,
            ));
            memo.insert(key, Rc::clone(&computed));
            computed
        };

        // Only the path is per-occurrence; everything else came from the memo.
        for rule in &outcome.rules {
            sink.insert(rule_finding(&head_entry.path, rule));
        }
        if outcome.over_budget {
            sink.insert(simple_finding(
                Severity::High,
                SVK_UNANALYZED_FILE,
                head_entry.path.clone(),
                ".gitattributes findings exceed per-file reporting budget",
            ));
        }
    }

    Ok(())
}

/// Unchanged non-root files whose macro uses changed meaning: their (unchanged)
/// text can no longer be assumed to override ancestors the way it did in base.
fn macro_tainted_paths<'a, S: TreeStore>(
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
    for (&path, entry) in head {
        let unchanged = base
            .get(path)
            .is_some_and(|b| b.id == entry.id && b.kind == entry.kind);
        if !path.contains(&b'/') || !unchanged {
            continue;
        }
        if !entry.kind.is_checkout_file() {
            out.insert(path);
        } else if let Ok((_, doc)) = resolve_and_parse(store, snap, entry, cache, resolve_budget)?
            && doc
                .rules
                .iter()
                .any(|r| !r.is_macro && r.attrs.iter().any(|a| changed.contains(&a.name)))
        {
            out.insert(path);
        }
    }
    Ok(out)
}

fn collect_gitattributes_entries<Id>(snap: &TreeSnapshot<Id>) -> Entries<'_, Id> {
    snap.walk
        .entries
        .iter()
        .filter(|e| is_gitattributes_raw(e.path.as_bytes()))
        .map(|e| (e.path.as_bytes(), e))
        .collect()
}

fn is_gitattributes_raw(raw: &[u8]) -> bool {
    let base = raw.rsplit(|&b| b == b'/').next().unwrap_or(raw);
    base.eq_ignore_ascii_case(GITATTRIBUTES_NAME)
}

/// Builds the root macro table and lists root files whose macros overflowed the cap.
fn load_root_macros<S: TreeStore>(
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

fn rule_finding(path: &RepoPath, rule: &DangerousRule) -> Finding {
    let message = match rule.kind {
        DangerKind::DriverHook => ".gitattributes configures git driver hook attribute",
        DangerKind::ReviewHiding => ".gitattributes hides or collapses diffs during review",
    };
    let mut raw_snippet = rule.pattern.clone();
    raw_snippet.push(b' ');
    raw_snippet.extend_from_slice(rule.attr.as_bytes());
    if let Some(val) = &rule.value {
        raw_snippet.extend_from_slice(val);
    }
    located_finding(
        rule.severity,
        SVK_GITATTRIBUTES_EVASION,
        path.clone(),
        Some(rule.line),
        None,
        message,
        Some(EscapedText::from_untrusted_snippet(&raw_snippet)),
    )
}
