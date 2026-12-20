//! Dangerous attribute classification and bounded macro expansion for A9.

use std::collections::{BTreeMap, BTreeSet};

use super::scope::{BUILTIN_DIFF_DRIVERS, hiding_severity};
use crate::finding::Severity;
use crate::parsers::{AttrState, GitAttr, GitAttrRule, GitAttributesDoc};

/// Maximum deduplicated dangerous attributes retained per `[attr]` macro.
pub(super) const MAX_ATTRS_PER_MACRO: usize = 64;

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

/// Deduplicated dangerous attribute stored in a root `[attr]` macro entry.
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
}

/// Bounded extraction output for one `.gitattributes` document.
#[derive(Clone, Debug)]
pub(super) struct ExtractedRules {
    pub rules: Vec<DangerousRule>,
    pub truncated: bool,
}

/// Root-level `[attr]` macro table mapping macro name to deduplicated dangerous attrs.
pub(super) type MacroTable = BTreeMap<Vec<u8>, BTreeSet<MacroAttr>>;

/// Merges root-level `[attr]` macros from `doc` into `macros`, supporting bounded
/// transitive expansion in declaration order (`m1` -> `m2`) with deduplication.
pub(super) fn merge_root_macros(doc: &GitAttributesDoc, macros: &mut MacroTable) {
    for rule in &doc.rules {
        if !rule.is_macro {
            continue;
        }
        let mut hits = BTreeSet::new();
        for attr in &rule.attrs {
            if hits.len() >= MAX_ATTRS_PER_MACRO {
                break;
            }
            if let Some(hit) = classify_attr(attr, b"*") {
                hits.insert(hit);
            } else if attr.state == AttrState::Set
                && let Some(prev) = macros.get(&attr.name)
            {
                for item in prev {
                    if hits.len() >= MAX_ATTRS_PER_MACRO {
                        break;
                    }
                    hits.insert(item.clone());
                }
            }
        }
        if !hits.is_empty() {
            let entry = macros.entry(rule.pattern.clone()).or_default();
            for item in hits {
                if entry.len() >= MAX_ATTRS_PER_MACRO {
                    break;
                }
                entry.insert(item);
            }
        }
    }
}

/// Extracts bounded, deduplicated dangerous rules from `doc`, expanding `root_macros`.
pub(super) fn extract_dangerous_rules(
    doc: &GitAttributesDoc,
    root_macros: &MacroTable,
    is_root: bool,
) -> ExtractedRules {
    let mut out = Vec::new();
    let mut truncated = false;

    for rule in &doc.rules {
        if rule.is_macro {
            if is_root && !collect_rule_attrs(rule, Some(root_macros), &mut out) {
                truncated = true;
                break;
            }
            continue;
        }
        if !collect_rule_attrs(rule, Some(root_macros), &mut out) {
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

fn collect_rule_attrs(
    rule: &GitAttrRule,
    macros: Option<&MacroTable>,
    out: &mut Vec<DangerousRule>,
) -> bool {
    let scope_pattern = if rule.is_macro {
        b"*".as_slice()
    } else {
        rule.pattern.as_slice()
    };
    let mut seen_on_line: BTreeSet<(&'static str, Option<Vec<u8>>, DangerKind)> = BTreeSet::new();

    for attr in &rule.attrs {
        if let Some(hit) = classify_attr(attr, scope_pattern) {
            if !push_dedup(rule, hit, &mut seen_on_line, out) {
                return false;
            }
            continue;
        }
        if let Some(table) = macros
            && attr.state == AttrState::Set
            && let Some(expanded) = table.get(&attr.name)
        {
            for item in expanded {
                let severity = match item.kind {
                    DangerKind::DriverHook => item.severity,
                    DangerKind::ReviewHiding => hiding_severity(scope_pattern),
                };
                let hit = MacroAttr {
                    attr: item.attr,
                    value: item.value.clone(),
                    kind: item.kind,
                    severity,
                };
                if !push_dedup(rule, hit, &mut seen_on_line, out) {
                    return false;
                }
            }
        }
    }
    true
}

fn push_dedup(
    rule: &GitAttrRule,
    hit: MacroAttr,
    seen: &mut BTreeSet<(&'static str, Option<Vec<u8>>, DangerKind)>,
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
