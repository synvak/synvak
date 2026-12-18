//! Fail-closed `SVK9004` policy-tamper detection for `synvak.toml` in `diff`.

use std::collections::{BTreeMap, BTreeSet};

use crate::analyzers::signals::{SVK_CONFIG_TAMPER, simple_finding};
use crate::analyzers::snapshot::TreeSnapshot;
use crate::finding::{Finding, Severity};
use crate::git::EntryKind;
use crate::path::RepoPath;

use super::CONFIG_FILENAME;

/// Returns `true` if `path` is root-level `synvak.toml` (any ASCII case) or
/// sits beneath a root-level directory named `synvak.toml` (any ASCII case).
pub(crate) fn is_config_path(path: &RepoPath) -> bool {
    is_config_raw_path(path.as_bytes())
}

/// Same as [`is_config_path`] over raw path bytes (including skipped entries).
pub(crate) fn is_config_raw_path(raw: &[u8]) -> bool {
    first_segment(raw).eq_ignore_ascii_case(CONFIG_FILENAME.as_bytes())
}

pub(crate) fn first_segment(raw: &[u8]) -> &[u8] {
    raw.split(|&b| b == b'/').next().unwrap_or(&[])
}

/// Only standard git file modes (`100644` / `100755`) are valid for `synvak.toml`;
/// unusual `Unknown(0o100xxx)` modes fail closed.
pub(crate) const fn is_plain_policy_file(kind: EntryKind) -> bool {
    matches!(kind, EntryKind::Regular | EntryKind::Executable)
}

type SegmentMap<'a, Id> = BTreeMap<&'a [u8], Vec<(&'a RepoPath, EntryKind, &'a Id)>>;

fn collect_config_segments<Id>(snap: &TreeSnapshot<Id>) -> SegmentMap<'_, Id> {
    let mut map: SegmentMap<'_, Id> = BTreeMap::new();
    for entry in &snap.walk.entries {
        if is_config_path(&entry.path) {
            map.entry(first_segment(entry.path.as_bytes()))
                .or_default()
                .push((&entry.path, entry.kind, &entry.id));
        }
    }
    map
}

/// Reports `SVK9004` (`High`) whenever `head` adds, modifies, removes, or
/// replaces `synvak.toml` (including ASCII case variants, symlinks, gitlinks,
/// or directory replacements) relative to `base`.
///
/// Emits at most one finding per distinct root segment (`synvak.toml`,
/// `SYNVAK.TOML`, ...) so a directory flood under `synvak.toml/` stays O(1)
/// in finding count.
///
/// Returns an empty set when `base` is `None` or empty, preserving the
/// `audit(T) == diff(empty_tree, T)` unification law (ADR-0006 §3.1).
#[must_use]
pub fn config_tamper_findings<Id: PartialEq>(
    base: Option<&TreeSnapshot<Id>>,
    head: &TreeSnapshot<Id>,
) -> BTreeSet<Finding> {
    let Some(base_snap) = base else {
        return BTreeSet::new();
    };
    if base_snap.walk.entries.is_empty() && base_snap.walk.skipped.is_empty() {
        return BTreeSet::new();
    }

    let base_segs = collect_config_segments(base_snap);
    let head_segs = collect_config_segments(head);

    let mut findings = BTreeSet::new();
    for (&seg, head_entries) in &head_segs {
        let non_canonical = seg != CONFIG_FILENAME.as_bytes();
        let non_plain_file = head_entries.len() != 1
            || head_entries[0].0.as_bytes() != seg
            || !is_plain_policy_file(head_entries[0].1);
        let changed = base_segs.get(seg) != Some(head_entries);
        if changed || non_canonical || non_plain_file {
            let msg = if base_segs.contains_key(seg) {
                "synvak.toml policy file modified or replaced in diff"
            } else {
                "synvak.toml policy file added in diff"
            };
            if let Ok(path) = RepoPath::new(seg.to_vec()) {
                findings.insert(simple_finding(Severity::High, SVK_CONFIG_TAMPER, path, msg));
            }
        }
    }
    for &seg in base_segs.keys() {
        if !head_segs.contains_key(seg)
            && let Ok(path) = RepoPath::new(seg.to_vec())
        {
            findings.insert(simple_finding(
                Severity::High,
                SVK_CONFIG_TAMPER,
                path,
                "synvak.toml policy file removed in diff",
            ));
        }
    }
    for skipped in head.walk.skipped.iter().chain(&base_snap.walk.skipped) {
        if is_config_raw_path(&skipped.path)
            && let Ok(path) = RepoPath::new(first_segment(&skipped.path).to_vec())
                .or_else(|_| RepoPath::new(CONFIG_FILENAME.as_bytes().to_vec()))
        {
            findings.insert(simple_finding(
                Severity::High,
                SVK_CONFIG_TAMPER,
                path,
                "synvak.toml policy path could not be analyzed in diff",
            ));
        }
    }
    findings
}
