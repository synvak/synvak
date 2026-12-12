//! ASCII case-collision detection across both leaf paths and parent directories.

use std::collections::BTreeMap;

use crate::analyzers::budget::FindingSink;
use crate::analyzers::signals::{SVK_CASE_COLLISION, simple_finding};
use crate::finding::Severity;
use crate::git::{TreeIndex, WalkEntry};
use crate::path::RepoPath;

/// Records `SVK5002` for full-path leaf collisions and directory-level ASCII
/// case collisions (e.g. `payload/` alongside `Payload/`).
pub(super) fn record_case_collisions<Id>(
    entries: &[WalkEntry<Id>],
    index: &TreeIndex,
    findings: &mut FindingSink,
) {
    let mut buckets: BTreeMap<Vec<u8>, Vec<&RepoPath>> = BTreeMap::new();
    for entry in entries {
        let lower: Vec<u8> = entry
            .path
            .as_bytes()
            .iter()
            .map(u8::to_ascii_lowercase)
            .collect();
        buckets.entry(lower).or_default().push(&entry.path);
    }
    for paths in buckets.values() {
        if paths.len() >= 2 {
            for path in paths {
                findings.insert(simple_finding(
                    Severity::High,
                    SVK_CASE_COLLISION,
                    (*path).clone(),
                    "ASCII case collision with another repository path",
                ));
                if findings.is_truncated()
                    && !findings.can_accept(Severity::High, SVK_CASE_COLLISION)
                {
                    return;
                }
            }
        }
    }
    for raw in index.ambiguous_dirs() {
        let Ok(path) = RepoPath::new(raw.to_vec()) else {
            continue;
        };
        findings.insert(simple_finding(
            Severity::High,
            SVK_CASE_COLLISION,
            path,
            "ASCII case collision with another repository path",
        ));
        if findings.is_truncated() && !findings.can_accept(Severity::High, SVK_CASE_COLLISION) {
            return;
        }
    }
}
