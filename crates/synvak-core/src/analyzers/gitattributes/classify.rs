//! Dangerous attribute classification and bounded rule extraction for A9.

use std::collections::BTreeSet;

use super::macros::{MAX_FILE_EXPANSION_STEPS, MacroTable};
use super::scope::{BUILTIN_DIFF_DRIVERS, hiding_severity};
use crate::finding::Severity;
use crate::parsers::{AttrState, GitAttr, GitAttrRule, GitAttributesDoc};

/// Maximum deduplicated dangerous rules extracted per `.gitattributes` file.
pub(super) const MAX_EXTRACTED_RULES_PER_FILE: usize = 4_096;

/// Category of a dangerous `.gitattributes` directive.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub(super) enum DangerKind {
    /// Custom external `filter=`, `diff=`, or `merge=` driver hook.
    DriverHook,
    /// Diff-hiding or review-evasion attribute (`-diff`, `binary`, `linguist-*`, `-merge`).
    ReviewHiding,
}

/// Classified dangerous attribute (before it is bound to a rule line).
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub(super) struct MacroAttr {
    pub attr: &'static str,
    pub value: Option<Vec<u8>>,
    pub kind: DangerKind,
    pub severity: Severity,
}

/// Normalized dangerous rule extracted from a `.gitattributes` file.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub(super) struct DangerousRule {
    pub pattern: Vec<u8>,
    pub attr: &'static str,
    pub value: Option<Vec<u8>>,
    pub kind: DangerKind,
    pub severity: Severity,
    pub line: u32,
    /// Position of the source rule in `GitAttributesDoc::rules` (links back to its tokens).
    pub index: u32,
}

/// Bounded extraction output for one `.gitattributes` document.
#[derive(Clone, Debug)]
pub(super) struct ExtractedRules {
    pub rules: Vec<DangerousRule>,
    pub truncated: bool,
}

type SeenOnLine = BTreeSet<(&'static str, Option<Vec<u8>>, DangerKind)>;

/// Extracts bounded, deduplicated dangerous rules from `doc`, expanding `root_macros`.
pub(super) fn extract_dangerous_rules(
    doc: &GitAttributesDoc,
    root_macros: &MacroTable,
    is_root: bool,
) -> ExtractedRules {
    let mut out = Vec::new();
    let mut truncated = false;
    // One budget for the whole file: per-line caps alone allow lines x cap work.
    let mut budget = MAX_FILE_EXPANSION_STEPS;

    for (index, rule) in doc.rules.iter().enumerate() {
        // Git only honours `[attr]` definitions in the root file.
        if rule.is_macro && !is_root {
            continue;
        }
        let index = u32::try_from(index).unwrap_or(u32::MAX);
        if !collect_rule_attrs(rule, index, root_macros, &mut budget, &mut out) {
            truncated = true;
            break;
        }
    }

    // Prioritize highest severity first so a flood of Low binary rules cannot
    // exhaust per-file reporting caps before High hooks or code-hiding rules.
    out.sort_by(|a, b| {
        b.severity
            .cmp(&a.severity)
            .then_with(|| a.line.cmp(&b.line))
            .then_with(|| a.pattern.cmp(&b.pattern))
            .then_with(|| a.attr.cmp(b.attr))
            .then_with(|| a.value.cmp(&b.value))
    });
    ExtractedRules {
        rules: out,
        truncated,
    }
}

/// Returns `false` when the per-file rule cap or the macro expansion cap was hit.
fn collect_rule_attrs(
    rule: &GitAttrRule,
    index: u32,
    macros: &MacroTable,
    budget: &mut usize,
    out: &mut Vec<DangerousRule>,
) -> bool {
    let scope_pattern = if rule.is_macro {
        b"*".as_slice()
    } else {
        rule.pattern.as_slice()
    };
    let mut seen_on_line = SeenOnLine::new();
    // Expansion happens here, at lookup time, so macro definition order is irrelevant.
    macros.expand(&rule.attrs, budget, |attr| {
        classify_attr(attr, scope_pattern)
            .is_none_or(|hit| push_dedup(rule, index, hit, &mut seen_on_line, out))
    })
}

fn push_dedup(
    rule: &GitAttrRule,
    index: u32,
    hit: MacroAttr,
    seen: &mut SeenOnLine,
    out: &mut Vec<DangerousRule>,
) -> bool {
    if !seen.insert((hit.attr, hit.value.clone(), hit.kind)) {
        return true;
    }
    if out.len() >= MAX_EXTRACTED_RULES_PER_FILE {
        return false;
    }
    out.push(DangerousRule {
        pattern: rule.pattern.clone(),
        attr: hit.attr,
        value: hit.value,
        kind: hit.kind,
        severity: hit.severity,
        line: rule.line,
        index,
    });
    true
}

fn classify_attr(attr: &GitAttr, pattern: &[u8]) -> Option<MacroAttr> {
    match (attr.name.as_slice(), &attr.state) {
        (b"filter", AttrState::Value(v)) if !v.is_empty() => Some(MacroAttr {
            attr: "filter=",
            value: Some(v.clone()),
            kind: DangerKind::DriverHook,
            severity: if v.as_slice() == b"lfs" {
                Severity::Medium
            } else {
                Severity::High
            },
        }),
        (b"diff", AttrState::Value(v)) if !v.is_empty() => {
            if BUILTIN_DIFF_DRIVERS.contains(&v.as_slice()) {
                return None;
            }
            Some(MacroAttr {
                attr: "diff=",
                value: Some(v.clone()),
                kind: DangerKind::DriverHook,
                severity: if v.as_slice() == b"lfs" {
                    Severity::Medium
                } else {
                    Severity::High
                },
            })
        }
        (b"merge", AttrState::Value(v)) if !v.is_empty() => match v.as_slice() {
            b"text" => None,
            b"binary" => Some(MacroAttr {
                attr: "merge=binary",
                value: None,
                kind: DangerKind::ReviewHiding,
                severity: hiding_severity(pattern),
            }),
            b"union" | b"lfs" => Some(MacroAttr {
                attr: "merge=",
                value: Some(v.clone()),
                kind: DangerKind::DriverHook,
                severity: Severity::Medium,
            }),
            _ => Some(MacroAttr {
                attr: "merge=",
                value: Some(v.clone()),
                kind: DangerKind::DriverHook,
                severity: Severity::High,
            }),
        },
        (b"diff", AttrState::Unset) => Some(hiding_attr("-diff", pattern)),
        (b"merge", AttrState::Unset) => Some(hiding_attr("-merge", pattern)),
        (b"binary", AttrState::Set) => Some(hiding_attr("binary", pattern)),
        // GitHub Linguist checks `"false"` case-sensitively; any other value enables hiding.
        (b"linguist-generated", AttrState::Set) => Some(hiding_attr("linguist-generated", pattern)),
        (b"linguist-generated", AttrState::Value(v)) if v.as_slice() != b"false" => {
            Some(hiding_attr("linguist-generated", pattern))
        }
        (b"linguist-vendored", AttrState::Set) => Some(hiding_attr("linguist-vendored", pattern)),
        (b"linguist-vendored", AttrState::Value(v)) if v.as_slice() != b"false" => {
            Some(hiding_attr("linguist-vendored", pattern))
        }
        _ => None,
    }
}

fn hiding_attr(attr: &'static str, pattern: &[u8]) -> MacroAttr {
    MacroAttr {
        attr,
        value: None,
        kind: DangerKind::ReviewHiding,
        severity: hiding_severity(pattern),
    }
}
