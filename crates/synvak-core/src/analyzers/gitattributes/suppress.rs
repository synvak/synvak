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

/// Whether a rule line uses a macro: the built-in `binary` or a root macro.
fn uses_macro(line: &GitAttrRule, macro_names: &BTreeSet<Vec<u8>>) -> bool {
    line.attrs
        .iter()
        .any(|a| a.name == b"binary" || macro_names.contains(&a.name))
}

/// Whether `line` can affect attribute `names`: it names one directly or uses a
/// macro that may expand to one.
fn touches(line: &GitAttrRule, names: &[&[u8]], macro_names: &BTreeSet<Vec<u8>>) -> bool {
    uses_macro(line, macro_names)
        || names
            .iter()
            .any(|n| line.attrs.iter().any(|a| a.name.as_slice() == *n))
}

/// Trailing same-property lines after every rule, compared from the end.
struct TailTable {
    head_count: Vec<u32>,
    head_macro: Vec<bool>,
    base_count: Vec<u32>,
    common: u32,
}

impl TailTable {
    fn build(
        head_doc: &GitAttributesDoc,
        base: &BaseSide<'_>,
        names: &[&[u8]],
        ctx: &Ctx<'_>,
    ) -> Self {
        let (head_count, head_macro) = suffix_counts(head_doc, names, ctx);
        let (base_count, _) = suffix_counts(base.doc, names, ctx);
        let common = common_suffix(head_doc, base.doc, names, ctx);
        Self {
            head_count,
            head_macro,
            base_count,
            common,
        }
    }

    fn equal_tail(&self, head_index: usize, base_index: usize, macros_equal: bool) -> bool {
        let (Some(&head_n), Some(&base_n)) = (
            self.head_count.get(head_index),
            self.base_count.get(base_index),
        ) else {
            return false;
        };
        if head_n != base_n || head_n > self.common {
            return false;
        }
        // A changed macro can silently change what a macro-using trailing line means.
        macros_equal || !self.head_macro.get(head_index).copied().unwrap_or(true)
    }
}

/// For each rule index: how many later lines touch `names`, and whether one uses a macro.
fn suffix_counts(doc: &GitAttributesDoc, names: &[&[u8]], ctx: &Ctx<'_>) -> (Vec<u32>, Vec<bool>) {
    let n = doc.rules.len();
    let mut count = vec![0u32; n];
    let mut has_macro = vec![false; n];
    let mut seen = 0u32;
    let mut macro_seen = false;
    for i in (0..n).rev() {
        count[i] = seen;
        has_macro[i] = macro_seen;
        let rule = &doc.rules[i];
        if rule.is_macro {
            continue;
        }
        if touches(rule, names, ctx.macro_names) {
            seen = seen.saturating_add(1);
            macro_seen |= uses_macro(rule, ctx.macro_names);
        }
    }
    (count, has_macro)
}

/// Length of the shared reversed sequence of same-property lines.
fn common_suffix(
    head_doc: &GitAttributesDoc,
    base_doc: &GitAttributesDoc,
    names: &[&[u8]],
    ctx: &Ctx<'_>,
) -> u32 {
    let head = head_doc
        .rules
        .iter()
        .rev()
        .filter(|r| !r.is_macro && touches(r, names, ctx.macro_names));
    let base = base_doc
        .rules
        .iter()
        .rev()
        .filter(|r| !r.is_macro && touches(r, names, ctx.macro_names));
    let common = head
        .zip(base)
        .take_while(|(h, b)| line_identical(h, b))
        .count();
    u32::try_from(common).unwrap_or(u32::MAX)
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
        (b, map)
    });
    let mut tails: BTreeMap<&'static [&'static [u8]], TailTable> = BTreeMap::new();

    let mut out = Vec::new();
    let mut over_budget = false;
    for rule in head_rules {
        if let Some((b, map)) = &base_state
            && is_unchanged(rule, head_doc, b, map, &mut tails, ctx)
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
    base: &BaseSide<'_>,
    map: &BTreeMap<RuleKey<'_>, (Severity, usize)>,
    tails: &mut BTreeMap<&'static [&'static [u8]], TailTable>,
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
    let names = attr_names(rule.attr);
    if base_sev < rule.severity || names.is_empty() {
        return false;
    }
    let (Some(head_line), Some(base_line)) = (
        head_doc.rules.get(rule.index as usize),
        base.doc.rules.get(base_idx),
    ) else {
        return false;
    };
    if !line_identical(head_line, base_line) {
        return false;
    }
    // A changed macro can silently change what a macro-using line means.
    if !ctx.macros_equal && uses_macro(head_line, ctx.macro_names) {
        return false;
    }
    let table = tails
        .entry(names)
        .or_insert_with(|| TailTable::build(head_doc, base, names, ctx));
    table.equal_tail(rule.index as usize, base_idx, ctx.macros_equal)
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
