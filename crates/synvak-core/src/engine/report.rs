//! Analysis report data structures (`Report`, `ScopeHeader`, `TreeRef`, ADR-0009).

use std::collections::BTreeSet;

use crate::finding::{Finding, Severity};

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
    /// `base` and `head` resolved to the same tree and revision label, so the diff is empty.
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

/// Tree reference passed to [`super::diff`] and [`super::audit`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TreeRef<'a, Id> {
    /// Tree content identity in the [`crate::git::TreeStore`] that governs analysis.
    pub id: &'a Id,
    /// Revision label reported in [`ScopeHeader`] and used for the equality warning.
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
    /// Configuration source: `"default"`, `"base"`, or `"cli"`.
    /// `"default"` when base and head name the same tree and the same revision
    /// and no CLI override is provided; nothing is loaded from the tree in that
    /// self-diff shortcut.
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
    /// Optional `fail_on` threshold from the active [`crate::BaseConfig`].
    /// Not rendered in report documents; consumed by the CLI for exit codes.
    pub policy_fail_on: Option<Severity>,
}
