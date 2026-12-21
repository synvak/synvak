//! Sound baseline subtraction for A9: a head rule is only dropped when nothing
//! can have changed its effective outcome (ordering, macros, deeper files).

use std::collections::{BTreeMap, BTreeSet};

use super::classify::{DangerKind, DangerousRule};
use crate::finding::Severity;
use crate::git::WalkEntry;
use crate::parsers::{GitAttrRule, GitAttributesDoc};

/// Maximum `SVK5006` findings emitted per `.gitattributes` file before failing closed.
pub const MAX_FINDINGS_PER_GITATTRIBUTES: usize = 64;

/// Memoized per-file result: rules to report (path-independent) and a budget flag.
#[derive(Debug)]
pub(super) struct FileOutcome {
    pub rules: Vec<DangerousRule>,
    pub over_budget: bool,
}

/// Parsed base side of one file pair.
pub(super) struct BaseSide<'a> {
    pub doc: &'a GitAttributesDoc,
    pub rules: &'a [DangerousRule],
}

type RuleKey<'a> = (&'a [u8], &'static str, Option<&'a [u8]>, DangerKind);

/// Git attribute names a dangerous rule label can be overridden through.
fn attr_names(label: &str) -> &'static [&'static [u8]] {
    match label {
        "filter=" => &[b"filter"],
        "diff=" | "-diff" => &[b"diff"],
        "merge=" | "merge=binary" | "-merge" => &[b"merge"],
        "binary" => &[b"binary", b"diff", b"merge"],
        "linguist-generated" => &[b"linguist-generated"],
        "linguist-vendored" => &[b"linguist-vendored"],
        _ => &[],
    }
}

/// Per-document index answering "can a later line override rule `i`?".
struct OverrideIndex<'a> {
    last_mention: BTreeMap<&'a [u8], usize>,
    last_macro_use: Option<usize>,
}

impl<'a> OverrideIndex<'a> {
    fn new(doc: &'a GitAttributesDoc, macro_names: &BTreeSet<Vec<u8>>) -> Self {
        let mut last_mention = BTreeMap::new();
        let mut last_macro_use = None;
        // `[attr]` lines never apply to paths themselves; their uses are tracked below.
        for (i, rule) in doc.rules.iter().enumerate().filter(|(_, r)| !r.is_macro) {
            for attr in &rule.attrs {
                last_mention.insert(attr.name.as_slice(), i);
                if attr.name == b"binary" || macro_names.contains(&attr.name) {
                    last_macro_use = Some(i);
                }
            }
        }
        Self {
            last_mention,
            last_macro_use,
        }
    }

    /// Conservative: any later line naming one of `names`, or using any macro, may override.
    fn may_override_after(&self, index: usize, names: &[&[u8]]) -> bool {
        self.last_macro_use.is_some_and(|m| m > index)
            || names
                .iter()
                .any(|n| self.last_mention.get(n).is_some_and(|&m| m > index))
    }
}

/// Inputs shared by every file pair in one run.
pub(super) struct Ctx<'a> {
    /// Names of root macros defined in base or head.
    pub macro_names: &'a BTreeSet<Vec<u8>>,
    /// Root macro tables are equal between base and head.
    pub macros_equal: bool,
}

fn line_identical(a: &GitAttrRule, b: &GitAttrRule) -> bool {
    a.is_macro == b.is_macro && a.pattern == b.pattern && a.attrs == b.attrs
}

/// Builds the ordered, capped list of findings to report for one head file.
pub(super) fn compute_outcome(
    head_doc: &GitAttributesDoc,
    head_rules: &[DangerousRule],
    base: Option<&BaseSide<'_>>,
    dirty_descendants: bool,
    ctx: &Ctx<'_>,
) -> FileOutcome {
    // Deeper `.gitattributes` files take precedence, so any change below this
    // directory can re-activate or mask a rule that textually did not change.
    let base = base.filter(|_| !dirty_descendants);
    let head_index = OverrideIndex::new(head_doc, ctx.macro_names);
    let base_state = base.map(|b| {
        let mut map: BTreeMap<RuleKey<'_>, (Severity, usize)> = BTreeMap::new();
        for r in b.rules {
            let key = (r.pattern.as_slice(), r.attr, r.value.as_deref(), r.kind);
            // Only the last occurrence can be free of a later override.
            let slot = map.entry(key).or_insert((r.severity, r.index as usize));
            if r.index as usize >= slot.1 {
                *slot = (r.severity, r.index as usize);
            }
        }
        (b, OverrideIndex::new(b.doc, ctx.macro_names), map)
    });

    let mut out = Vec::new();
    let mut over_budget = false;
    for rule in head_rules {
        if let Some((b, base_index, map)) = &base_state
            && is_unchanged(rule, head_doc, &head_index, b, base_index, map, ctx)
        {
            continue;
        }
        if out.len() >= MAX_FINDINGS_PER_GITATTRIBUTES {
            over_budget = true;
            break;
        }
        out.push(rule.clone());
    }
    FileOutcome {
        rules: out,
        over_budget,
    }
}

fn is_unchanged(
    rule: &DangerousRule,
    head_doc: &GitAttributesDoc,
    head_index: &OverrideIndex<'_>,
    base: &BaseSide<'_>,
    base_index: &OverrideIndex<'_>,
    map: &BTreeMap<RuleKey<'_>, (Severity, usize)>,
    ctx: &Ctx<'_>,
) -> bool {
    let key = (
        rule.pattern.as_slice(),
        rule.attr,
        rule.value.as_deref(),
        rule.kind,
    );
    let Some(&(base_sev, base_idx)) = map.get(&key) else {
        return false;
    };
    let (Some(head_line), Some(base_line)) = (
        head_doc.rules.get(rule.index as usize),
        base.doc.rules.get(base_idx),
    ) else {
        return false;
    };
    let names = attr_names(rule.attr);
    base_sev >= rule.severity
        && !names.is_empty()
        && line_identical(head_line, base_line)
        // A changed macro can silently change what a macro-using line means.
        && (ctx.macros_equal
            || !head_line.attrs.iter().any(|a| ctx.macro_names.contains(&a.name)))
        && !head_index.may_override_after(rule.index as usize, names)
        && !base_index.may_override_after(base_idx, names)
}

/// Strict ancestor directories (including the root `b""`) of every non-root
/// `.gitattributes` that was added, removed, or changed between base and head,
/// plus those of any path in `extra` (e.g. unchanged files affected by macro edits).
pub(super) fn dirty_ancestor_dirs<'a, Id: PartialEq>(
    head: &BTreeMap<&'a [u8], &WalkEntry<Id>>,
    base: &BTreeMap<&'a [u8], &WalkEntry<Id>>,
    extra: &BTreeSet<&'a [u8]>,
) -> BTreeSet<&'a [u8]> {
    let mut dirty = BTreeSet::new();
    let changed = head
        .iter()
        .filter(|&(p, h)| base.get(p).is_none_or(|b| b.id != h.id || b.kind != h.kind))
        .map(|(p, _)| *p)
        .chain(base.keys().filter(|p| !head.contains_key(*p)).copied())
        .chain(extra.iter().copied());
    for path in changed {
        let mut dir = dir_of(path);
        // Walk up so each directory is inserted once per ancestor chain.
        while !dir.is_empty() {
            dir = dir_of(dir);
            if !dirty.insert(dir) {
                break;
            }
        }
    }
    dirty
}

/// Directory part of a POSIX-separated path (`b""` for top-level entries).
pub(super) fn dir_of(path: &[u8]) -> &[u8] {
    path.iter()
        .rposition(|&b| b == b'/')
        .map_or(&path[..0], |pos| &path[..pos])
}
