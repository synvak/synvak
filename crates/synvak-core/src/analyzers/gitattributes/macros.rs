//! Root `[attr]` macro table with order-independent, bounded transitive expansion.

use std::collections::{BTreeMap, BTreeSet};

use crate::parsers::{AttrState, GitAttr, GitAttributesDoc};

/// Maximum distinct attribute tokens retained per `[attr]` macro.
pub(super) const MAX_ATTRS_PER_MACRO: usize = 64;

/// Maximum attribute tokens visited while expanding one rule line (fail-closed beyond).
pub(super) const MAX_EXPANSION_STEPS: usize = 4_096;

/// Maximum macro-body tokens expanded across ONE `.gitattributes` file (fail-closed beyond).
/// The per-line cap alone lets thousands of use lines each burn a full line budget.
pub(super) const MAX_FILE_EXPANSION_STEPS: usize = 100_000;

/// Maximum tokens visited while diffing macro tables; beyond it every remaining
/// macro is conservatively treated as changed.
const MAX_TABLE_DIFF_STEPS: usize = 500_000;

/// Root-level `[attr]` macro definitions holding ALL attributes of each macro
/// (not only dangerous ones) so later analysis can see restoring attributes.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(super) struct MacroTable {
    defs: BTreeMap<Vec<u8>, BTreeSet<GitAttr>>,
    /// Some macro name was defined by more than one `[attr]` line. Git keeps only
    /// the LAST definition, so the union in `defs` is no longer an exact model.
    redefined: bool,
}

impl MacroTable {
    pub(super) const fn new() -> Self {
        Self {
            defs: BTreeMap::new(),
            redefined: false,
        }
    }

    /// Merges the `[attr]` definitions of `doc` (union per name, which
    /// over-approximates case-variant root files). Returns `true` if any macro
    /// exceeded [`MAX_ATTRS_PER_MACRO`] and attributes were dropped.
    pub(super) fn merge_doc(&mut self, doc: &GitAttributesDoc) -> bool {
        let mut overflow = false;
        for rule in doc.rules.iter().filter(|r| r.is_macro) {
            self.redefined |= self.defs.contains_key(&rule.pattern);
            let entry = self.defs.entry(rule.pattern.clone()).or_default();
            for attr in &rule.attrs {
                if entry.contains(attr) {
                    continue;
                }
                if entry.len() >= MAX_ATTRS_PER_MACRO {
                    overflow = true;
                    break;
                }
                entry.insert(attr.clone());
            }
        }
        overflow
    }

    /// `true` when any macro name has several definitions, so definition order
    /// (which this table does not model) can change meaning undetectably.
    pub(super) const fn has_redefinition(&self) -> bool {
        self.redefined
    }

    /// Names of all defined macros.
    pub(super) fn names(&self) -> impl Iterator<Item = &Vec<u8>> {
        self.defs.keys()
    }

    /// Visits `attrs` and, transitively, the body of every set macro (each macro
    /// expanded at most once per call, so cycles terminate). Stops and returns
    /// `false` when `visit` returns `false`, [`MAX_EXPANSION_STEPS`] is exceeded, or
    /// `budget` (macro-body tokens still allowed for the whole file) runs out.
    pub(super) fn expand<'a>(
        &'a self,
        attrs: &'a [GitAttr],
        budget: &mut usize,
        mut visit: impl FnMut(&GitAttr) -> bool,
    ) -> bool {
        let mut visited: BTreeSet<&[u8]> = BTreeSet::new();
        let mut stack: Vec<&GitAttr> = attrs.iter().rev().collect();
        let mut steps = 0usize;
        while let Some(attr) = stack.pop() {
            steps += 1;
            if steps > MAX_EXPANSION_STEPS || !visit(attr) {
                return false;
            }
            if attr.state == AttrState::Set
                && let Some(body) = self.defs.get(&attr.name)
                && visited.insert(attr.name.as_slice())
            {
                if *budget < body.len() {
                    return false;
                }
                *budget -= body.len();
                stack.extend(body.iter().rev());
            }
        }
        true
    }

    /// Fully expanded attribute set reachable from macro `name`, plus whether the
    /// expansion was truncated (step cap or exhausted shared `budget`).
    fn effective(&self, name: &[u8], budget: &mut usize) -> (BTreeSet<GitAttr>, bool) {
        let root = [GitAttr {
            name: name.to_vec(),
            state: AttrState::Set,
        }];
        let mut seen = BTreeSet::new();
        let complete = self.expand(&root, budget, |a| {
            seen.insert(a.clone());
            true
        });
        (seen, !complete)
    }

    /// Macros whose effective expansion differs between `self` (base) and `head`,
    /// over the UNION of names (a macro defined on one side only is changed).
    /// Equal tables short-circuit. A truncated expansion on either side is not
    /// comparable: an attacker could spend the shared budget on filler macros so a
    /// real change is truncated identically on both sides. In that case every name
    /// from both tables is reported changed (over-reporting only widens the dirty set).
    pub(super) fn changed_in(&self, head: &Self) -> BTreeSet<Vec<u8>> {
        if self == head {
            return BTreeSet::new();
        }
        let all: BTreeSet<&Vec<u8>> = self.defs.keys().chain(head.defs.keys()).collect();
        let mut budget = MAX_TABLE_DIFF_STEPS;
        let mut changed = BTreeSet::new();
        for name in &all {
            let (base_set, base_cut) = self.effective(name, &mut budget);
            let (head_set, head_cut) = head.effective(name, &mut budget);
            if base_cut || head_cut {
                return all.into_iter().cloned().collect();
            }
            let one_sided = !self.defs.contains_key(*name) || !head.defs.contains_key(*name);
            if one_sided || base_set != head_set {
                changed.insert((*name).clone());
            }
        }
        changed
    }
}
