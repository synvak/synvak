//! Base/head subtraction predicates for [`super::diff`] (fail-closed, ADR-0009).

use crate::analyzers::signals::{
    MALFORMED_JSON_MSG, SVK_UNANALYZED_FILE, SVK_UNANALYZED_TREE_ENTRY,
};
use crate::analyzers::snapshot::TreeSnapshot;
use crate::finding::{Finding, Severity, SignalId};
use crate::git::{EntryKind, Resolution, ResolveBudget};
use crate::path::RepoPath;

pub(super) fn is_unanalyzed_signal(id: &SignalId) -> bool {
    matches!(id.as_str(), SVK_UNANALYZED_FILE | SVK_UNANALYZED_TREE_ENTRY)
}

/// Returns `true` when `path` resolves to the exact same immutable target in both trees.
///
/// Missing entries (`None == None`), directory symlinks, and `Unanalyzed` or
/// `TooManyHops` resolutions are never treated as equal: both are budget
/// truncations ("unknown"), and a host following more links than
/// `MAX_SYMLINK_HOPS` may reach content added only in `head`.
pub(super) fn same_resolved_target<Id: Clone + Ord>(
    base: &TreeSnapshot<Id>,
    head: &TreeSnapshot<Id>,
    path: &RepoPath,
    base_resolve: &mut ResolveBudget,
    head_resolve: &mut ResolveBudget,
) -> bool {
    match (
        base.resolve_file_with_budget(path, base_resolve),
        head.resolve_file_with_budget(path, head_resolve),
    ) {
        (Some(b), Some(h)) => b.id == h.id && b.kind == h.kind,
        (None, None) => match (base.entry(path), head.entry(path)) {
            (Some(b), Some(h)) if b.id == h.id && b.kind == h.kind => {
                match b.kind {
                    // Non-file unknown modes have host-dependent checkout behavior.
                    EntryKind::Unknown(_) => return false,
                    EntryKind::Symlink => {}
                    _ => return true,
                }
                let h_res = head.index.resolve_with_budget(path, head_resolve);
                // `CaseFolded`/`CaseAmbiguous` links reach host-dependent
                // content, so like directory links they are never "unchanged".
                matches!(
                    h_res,
                    Resolution::Outside | Resolution::Dangling | Resolution::InvalidTarget
                ) && base.index.resolve_with_budget(path, base_resolve) == h_res
            }
            (None, None) => base.same_plain_dir_subtree(head, path),
            _ => false,
        },
        _ => false,
    }
}

/// Lowers a `high` strict JSON syntax error to `medium` when the config is the
/// same in both trees, so one broken file does not block every change
/// (ADR-0009 §4). It is still reported, and `critical` is never lowered.
pub(super) fn lower_if_unchanged<Id: Clone + Ord>(
    mut finding: Finding,
    base: &TreeSnapshot<Id>,
    head: &TreeSnapshot<Id>,
    base_resolve: &mut ResolveBudget,
    head_resolve: &mut ResolveBudget,
) -> Finding {
    if finding.severity == Severity::High
        && finding.message == MALFORMED_JSON_MSG
        && same_resolved_target(base, head, &finding.path, base_resolve, head_resolve)
    {
        finding.severity = Severity::Medium;
    }
    finding
}
