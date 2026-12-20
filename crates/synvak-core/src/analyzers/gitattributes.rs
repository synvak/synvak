//! A9 `.gitattributes` review-evasion and git-driver hook analyzer (`SVK5006`).

mod cache;
mod classify;
mod scope;

pub use self::cache::MAX_TOTAL_GITATTRIBUTES_BYTES;

use std::collections::{BTreeMap, BTreeSet};

use self::cache::{GitAttrCache, resolve_and_parse};
use self::classify::{DangerKind, DangerousRule, MacroTable, merge_root_macros};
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

/// Maximum `SVK5006` findings emitted per `.gitattributes` file before failing closed.
pub const MAX_FINDINGS_PER_GITATTRIBUTES: usize = 64;

const GITATTRIBUTES_NAME: &[u8] = b".gitattributes";

type BaselineKey = (Vec<u8>, &'static str, Option<Vec<u8>>, DangerKind);
type EmittedKey<'a> = (&'a [u8], &'static str, Option<&'a [u8]>, DangerKind, u32);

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

    let head_macros = load_root_macros(store, head, &head_entries, &mut head_cache, head_resolve)?;
    let base_macros = match base {
        Some(bs) => load_root_macros(store, bs, &base_entries, &mut base_cache, base_resolve)?,
        None => MacroTable::new(),
    };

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

        // Fast-path only after `head` parsed cleanly and no root macros changed.
        if let Some(be) = base_entry
            && head_entry.kind.is_checkout_file()
            && be.kind.is_checkout_file()
            && head_entry.id == be.id
            && head_macros == base_macros
        {
            continue;
        }

        let extracted = head_cache.get_or_extract(&head_blob_id, &head_doc, &head_macros, is_root);
        if extracted.truncated {
            sink.insert(simple_finding(
                Severity::High,
                SVK_UNANALYZED_FILE,
                head_entry.path.clone(),
                ".gitattributes rules exceed extraction budget",
            ));
        }
        if extracted.rules.is_empty() {
            continue;
        }

        let base_baseline = match (base, base_entry) {
            (Some(bs), Some(be)) => {
                match resolve_and_parse(store, bs, be, &mut base_cache, base_resolve)? {
                    Ok((base_blob_id, base_doc)) => {
                        let base_ext = base_cache.get_or_extract(
                            &base_blob_id,
                            &base_doc,
                            &base_macros,
                            is_root,
                        );
                        baseline_map(&base_ext.rules)
                    }
                    // Fail-closed: unanalyzed base never suppresses head findings.
                    Err(_) => BTreeMap::new(),
                }
            }
            _ => BTreeMap::new(),
        };

        let mut emitted = 0usize;
        let mut emitted_keys: BTreeSet<EmittedKey<'_>> = BTreeSet::new();
        for rule in &extracted.rules {
            if !base_baseline.is_empty() {
                let key = (
                    rule.pattern.clone(),
                    rule.attr,
                    rule.value.clone(),
                    rule.kind,
                );
                if base_baseline
                    .get(&key)
                    .is_some_and(|&base_sev| base_sev >= rule.severity)
                {
                    continue;
                }
            }
            let dedup = (
                rule.pattern.as_slice(),
                rule.attr,
                rule.value.as_deref(),
                rule.kind,
                rule.line,
            );
            if !emitted_keys.insert(dedup) {
                continue;
            }
            if emitted >= MAX_FINDINGS_PER_GITATTRIBUTES {
                sink.insert(simple_finding(
                    Severity::High,
                    SVK_UNANALYZED_FILE,
                    head_entry.path.clone(),
                    ".gitattributes findings exceed per-file reporting budget",
                ));
                break;
            }
            sink.insert(rule_finding(&head_entry.path, rule));
            emitted += 1;
        }
    }

    Ok(())
}

fn collect_gitattributes_entries<Id>(snap: &TreeSnapshot<Id>) -> BTreeMap<&[u8], &WalkEntry<Id>> {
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

fn load_root_macros<S: TreeStore>(
    store: &S,
    snap: &TreeSnapshot<S::Id>,
    entries: &BTreeMap<&[u8], &WalkEntry<S::Id>>,
    cache: &mut GitAttrCache<S::Id>,
    resolve_budget: &mut ResolveBudget,
) -> Result<MacroTable, EngineError> {
    let mut macros = MacroTable::new();
    for (&path_bytes, entry) in entries {
        if path_bytes.contains(&b'/') {
            continue;
        }
        if let Ok((_, doc)) = resolve_and_parse(store, snap, entry, cache, resolve_budget)? {
            merge_root_macros(&doc, &mut macros);
        }
    }
    Ok(macros)
}

fn baseline_map(rules: &[DangerousRule]) -> BTreeMap<BaselineKey, Severity> {
    let mut map: BTreeMap<BaselineKey, Severity> = BTreeMap::new();
    for r in rules {
        let key = (r.pattern.clone(), r.attr, r.value.clone(), r.kind);
        map.entry(key)
            .and_modify(|s| *s = (*s).max(r.severity))
            .or_insert(r.severity);
    }
    map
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
