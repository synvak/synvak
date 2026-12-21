//! Root `[attr]` macro table with order-independent, bounded transitive expansion.

use std::collections::{BTreeMap, BTreeSet};

use crate::parsers::{AttrState, GitAttr, GitAttributesDoc};

/// Maximum distinct attribute tokens retained per `[attr]` macro.
pub(super) const MAX_ATTRS_PER_MACRO: usize = 64;

/// Maximum attribute tokens visited while expanding one rule line (fail-closed beyond).
pub(super) const MAX_EXPANSION_STEPS: usize = 4_096;

/// Root-level `[attr]` macro definitions holding ALL attributes of each macro
/// (not only dangerous ones) so later analysis can see restoring attributes.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(super) struct MacroTable {
    defs: BTreeMap<Vec<u8>, BTreeSet<GitAttr>>,
}

impl MacroTable {
    pub(super) const fn new() -> Self {
        Self {
            defs: BTreeMap::new(),
        }
    }

    /// Merges the `[attr]` definitions of `doc` (union per name, which
    /// over-approximates case-variant root files). Returns `true` if any macro
    /// exceeded [`MAX_ATTRS_PER_MACRO`] and attributes were dropped.
    pub(super) fn merge_doc(&mut self, doc: &GitAttributesDoc) -> bool {
        let mut overflow = false;
        for rule in doc.rules.iter().filter(|r| r.is_macro) {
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

    /// Names of all defined macros.
    pub(super) fn names(&self) -> impl Iterator<Item = &Vec<u8>> {
        self.defs.keys()
    }

    /// Visits `attrs` and, transitively, the body of every set macro (each macro
    /// expanded at most once per call, so cycles terminate). Stops and returns
    /// `false` when `visit` returns `false` or [`MAX_EXPANSION_STEPS`] is exceeded.
    pub(super) fn expand<'a>(
        &'a self,
        attrs: &'a [GitAttr],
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
                stack.extend(body.iter().rev());
            }
        }
        true
    }

    /// Fully expanded attribute set reachable from macro `name`.
    fn effective(&self, name: &[u8]) -> BTreeSet<GitAttr> {
        let root = [GitAttr {
            name: name.to_vec(),
            state: AttrState::Set,
        }];
        let mut seen = BTreeSet::new();
        // A truncated expansion still yields a deterministic (partial) set.
        self.expand(&root, |a| {
            seen.insert(a.clone());
            true
        });
        seen
    }

    /// Macros defined in `self` (base) whose effective expansion differs in `head`.
    pub(super) fn changed_in(&self, head: &Self) -> BTreeSet<Vec<u8>> {
        self.defs
            .keys()
            .filter(|name| self.effective(name) != head.effective(name))
            .cloned()
            .collect()
    }
}
