//! Unified `diff` / `audit` analysis engine (ADR-0004, ADR-0009).

use std::collections::BTreeSet;

use synvak_db::Db;

use crate::analyzers::budget::{FindingSink, JsonCache};
use crate::analyzers::heuristics::mode_transition_findings;
use crate::analyzers::indirection::indirection_findings_with_caches;
use crate::analyzers::signals::{SVK_UNANALYZED_FILE, SVK_UNANALYZED_TREE_ENTRY};
use crate::analyzers::snapshot::TreeSnapshot;
use crate::analyzers::tree::analyze_snapshot_with_cache;
use crate::error::EngineError;
use crate::finding::{Finding, SignalId};
use crate::git::{EntryKind, Resolution, ResolveBudget, TreeStore};
use crate::path::RepoPath;

/// Analysis mode recorded in [`ScopeHeader`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AnalysisMode {
    /// Full-tree audit (`audit(head) = diff(empty_tree, head)`).
    Audit,
    /// Differential analysis between `base` and `head` trees.
    Diff,
}

impl AnalysisMode {
    /// Returns the canonical lowercase mode string.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Audit => "audit",
            Self::Diff => "diff",
        }
    }
}

/// Deterministic warning derived strictly from analysis inputs (ADR-0006, ADR-0009 §3).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum ReportWarning {
    /// `base` and `head` resolved to the same object id, so the diff is empty.
    BaseEqualsHead,
}

impl ReportWarning {
    /// Returns the canonical warning message.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::BaseEqualsHead => "base_oid equals head_oid; diff is empty",
        }
    }

    /// Returns the stable machine-readable warning code used in `json` output.
    #[must_use]
    pub const fn code(self) -> &'static str {
        match self {
            Self::BaseEqualsHead => "base_equals_head",
        }
    }
}

/// Tree reference passed to [`diff`] and [`audit`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TreeRef<'a, Id> {
    /// Tree object id in the [`TreeStore`].
    pub id: &'a Id,
    /// Canonical object identifier string reported in [`ScopeHeader`].
    pub oid: String,
}

/// Mandatory scope metadata attached to every [`Report`] (ADR-0009 §2).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ScopeHeader {
    /// `audit` or `diff`.
    pub mode: AnalysisMode,
    /// Base object id (`None` in `audit` mode).
    pub base_oid: Option<String>,
    /// Head object id.
    pub head_oid: String,
    /// Number of walked entries scanned in the target tree.
    pub files_scanned: u64,
    /// Number of tree entries skipped during the target tree walk.
    pub files_skipped: u64,
    /// Lowercase hex SHA-256 of the canonical `synvak-db.json` snapshot.
    pub db_sha256: String,
    /// Configuration source (`"default"` in v0.1).
    pub config_source: &'static str,
    /// Deterministic warnings from the analysis inputs.
    pub warnings: Vec<ReportWarning>,
}

/// Complete deterministic analysis output ready for rendering.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Report {
    /// Scope metadata header.
    pub scope: ScopeHeader,
    /// Sorted, deduplicated findings.
    pub findings: BTreeSet<Finding>,
}

/// Runs a differential analysis between `base` (`None` for an empty tree) and `head`.
///
/// Findings already present in `base` are subtracted so only newly introduced
/// or escalated findings in `head` are reported.
///
/// # Errors
///
/// Returns [`EngineError`] if reading or walking either tree fails.
pub fn diff<S: TreeStore>(
    store: &S,
    base: Option<TreeRef<'_, S::Id>>,
    head: TreeRef<'_, S::Id>,
    db: &Db,
) -> Result<Report, EngineError> {
    let mode = if base.is_some() {
        AnalysisMode::Diff
    } else {
        AnalysisMode::Audit
    };
    let base_oid = base.as_ref().map(|b| b.oid.clone());
    let db_sha256 = db.sha256_hex();

    if let Some(ref b) = base
        && (b.id == head.id || b.oid == head.oid)
    {
        return Ok(Report {
            scope: ScopeHeader {
                mode,
                base_oid,
                head_oid: head.oid,
                files_scanned: 0,
                files_skipped: 0,
                db_sha256,
                config_source: "default",
                warnings: vec![ReportWarning::BaseEqualsHead],
            },
            findings: BTreeSet::new(),
        });
    }

    // Keep `base` and `head` parse/resolve budgets strictly decoupled so `head`
    // cannot exhaust `base`'s budget and mask findings via subtraction.
    let mut head_cache = JsonCache::new();
    let mut base_cache = JsonCache::new();
    let mut head_resolve = ResolveBudget::new();
    let mut base_resolve = ResolveBudget::new();
    let head_snap = TreeSnapshot::read(store, Some(head.id))?;
    let head_analysis =
        analyze_snapshot_with_cache(store, &head_snap, db, &mut head_cache, &mut head_resolve)?;
    let base_snap = base
        .map(|b| TreeSnapshot::read(store, Some(b.id)))
        .transpose()?;
    let mut sink = FindingSink::new();
    match &base_snap {
        None => sink.insert_prioritized(head_analysis.findings),
        Some(bs) => {
            let base_analysis =
                analyze_snapshot_with_cache(store, bs, db, &mut base_cache, &mut base_resolve)?;
            for f in head_analysis.findings {
                if FindingSink::is_truncation_sentinel(&f) {
                    sink.mark_truncated();
                    continue;
                }
                // Fail-closed signals (`SVK9002`/`SVK9003`) mean "unknown", never
                // "equal", so they are sticky and never subtracted in `diff`.
                let subtract = !is_unanalyzed_signal(&f.signal_id)
                    && base_analysis.findings.contains(&f)
                    && same_resolved_target(
                        bs,
                        &head_snap,
                        &f.path,
                        &mut base_resolve,
                        &mut head_resolve,
                    );
                if !subtract {
                    sink.insert(f);
                }
            }
        }
    }
    // X25 and A7c compare both trees directly, so they bypass the subtraction above.
    sink.insert_prioritized(indirection_findings_with_caches(
        store,
        base_snap.as_ref(),
        &head_snap,
        db,
        &mut base_cache,
        &mut head_cache,
        &mut base_resolve,
        &mut head_resolve,
    )?);
    sink.insert_prioritized(mode_transition_findings(base_snap.as_ref(), &head_snap));
    let findings = sink.finish()?;

    Ok(Report {
        scope: ScopeHeader {
            mode,
            base_oid,
            head_oid: head.oid,
            files_scanned: head_analysis.files_scanned,
            files_skipped: head_analysis.files_skipped,
            db_sha256,
            config_source: "default",
            warnings: Vec::new(),
        },
        findings,
    })
}

/// Runs a full-tree audit on `head`, implemented as `diff(store, None, head, db)`.
///
/// # Errors
///
/// Returns [`EngineError`] if reading or walking `head` fails.
pub fn audit<S: TreeStore>(
    store: &S,
    head: TreeRef<'_, S::Id>,
    db: &Db,
) -> Result<Report, EngineError> {
    diff(store, None, head, db)
}

fn is_unanalyzed_signal(id: &SignalId) -> bool {
    matches!(id.as_str(), SVK_UNANALYZED_FILE | SVK_UNANALYZED_TREE_ENTRY)
}

/// Returns `true` when `path` resolves to the exact same immutable target in both trees.
///
/// Missing entries (`None == None`), directory symlinks, and `Unanalyzed` or
/// `TooManyHops` resolutions are never treated as equal: both are budget
/// truncations ("unknown"), and a host following more links than
/// `MAX_SYMLINK_HOPS` may reach content added only in `head`.
fn same_resolved_target<Id: Clone + Ord>(
    base: &TreeSnapshot<Id>,
    head: &TreeSnapshot<Id>,
    path: &RepoPath,
    base_resolve: &mut ResolveBudget,
    head_resolve: &mut ResolveBudget,
) -> bool {
    match (
        base.resolve_file_with_budget(path, base_resolve)
            .map(|e| &e.id),
        head.resolve_file_with_budget(path, head_resolve)
            .map(|e| &e.id),
    ) {
        (Some(b), Some(h)) => b == h,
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

#[cfg(test)]
mod tests {
    use synvak_db::Db;

    use super::{AnalysisMode, ReportWarning, TreeRef, audit, diff};
    use crate::git::{MemId, MemTreeStore, RawEntry};

    fn tref<'a>(id: &'a MemId, oid: &str) -> TreeRef<'a, MemId> {
        TreeRef {
            id,
            oid: oid.into(),
        }
    }

    fn file(name: &[u8], id: MemId) -> RawEntry<MemId> {
        RawEntry {
            name: name.to_vec(),
            mode: 0o100_644,
            id,
        }
    }

    #[test]
    fn audit_equals_diff_from_empty_tree() {
        let db = Db::embedded().expect("embedded db");
        let mut store = MemTreeStore::new();
        let env_blob = store.add_blob(b"SECRET=1\n".to_vec());
        let head = store.add_tree(vec![file(b".env", env_blob)]);

        let rep = audit(&store, tref(&head, "head1"), db).expect("audit");

        assert_eq!(rep.scope.mode, AnalysisMode::Audit);
        assert_eq!(rep.scope.base_oid, None);
        assert_eq!(rep.scope.head_oid, "head1");
        assert_eq!(rep.scope.files_scanned, 1);
        assert_eq!(rep.scope.db_sha256, db.sha256_hex());
        assert!(rep.scope.warnings.is_empty());
        assert_eq!(rep.findings.len(), 1);
    }

    #[test]
    fn diff_subtracts_preexisting_base_findings() {
        let db = Db::embedded().expect("embedded db");
        let mut store = MemTreeStore::new();
        let env_blob = store.add_blob(b"SECRET=1\n".to_vec());
        let envrc_blob = store.add_blob(b"echo synvak-fixture\n".to_vec());

        let base = store.add_tree(vec![file(b".env", env_blob)]);
        let head = store.add_tree(vec![file(b".env", env_blob), file(b".envrc", envrc_blob)]);

        let rep = diff(&store, Some(tref(&base, "base1")), tref(&head, "head1"), db).expect("diff");

        assert_eq!(rep.scope.mode, AnalysisMode::Diff);
        assert_eq!(rep.scope.base_oid.as_deref(), Some("base1"));
        assert_eq!(rep.findings.len(), 1);
        let finding = rep.findings.iter().next().expect("one finding");
        assert_eq!(finding.path.as_bytes(), b".envrc");
        assert_eq!(finding.db_entry_id.as_deref(), Some("shell.direnv.envrc"));
    }

    #[test]
    fn diff_with_equal_base_and_head_warns_and_is_empty() {
        let db = Db::embedded().expect("embedded db");
        let mut store = MemTreeStore::new();
        let env_blob = store.add_blob(b"SECRET=1\n".to_vec());
        let tree = store.add_tree(vec![file(b".env", env_blob)]);

        let rep = diff(&store, Some(tref(&tree, "same")), tref(&tree, "same"), db).expect("diff");

        assert_eq!(rep.scope.warnings, vec![ReportWarning::BaseEqualsHead]);
        assert!(rep.findings.is_empty());
        assert_eq!(rep.scope.files_scanned, 0);
    }
}
