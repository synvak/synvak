//! Pure report renderers (ADR-0009 §2–§3).
//!
//! Renderers take a finished [`Report`] and return the complete `stdout`
//! document as a `String`; they never touch I/O, the environment, or the
//! clock, so identical reports always render to identical bytes.

pub mod explain;
pub mod json;
pub mod text;

use crate::engine::Report;
use crate::escape::EscapedText;
use crate::finding::{Finding, Severity};

pub use explain::{render_explain_json, render_explain_text};
pub use json::render_json;
pub use text::{TextOptions, render_text};

/// Version of the `json` report contract (ADR-0009 §2).
pub const REPORT_SCHEMA_VERSION: &str = "1.0";

/// Maximum escaped characters of an untrusted snippet in any output (ADR-0009 §2).
pub const MAX_SNIPPET_CHARS: usize = 120;

/// Severities from most to least severe, the order every renderer presents them in.
const SEVERITIES_DESC: [Severity; 5] = [
    Severity::Critical,
    Severity::High,
    Severity::Medium,
    Severity::Low,
    Severity::Info,
];

/// Findings ordered most severe first, then by the canonical `Finding` order.
///
/// The `BTreeSet` order ascends by severity; readers want the worst first, but
/// a plain reverse would also reverse paths, so only the severity key flips.
fn ordered_findings(report: &Report) -> Vec<&Finding> {
    let mut findings: Vec<&Finding> = report.findings.iter().collect();
    findings.sort_by(|a, b| b.severity.cmp(&a.severity).then_with(|| a.cmp(b)));
    findings
}

/// Count of findings per severity, in [`SEVERITIES_DESC`] order.
fn severity_counts(report: &Report) -> [(Severity, u64); 5] {
    SEVERITIES_DESC.map(|severity| {
        let count = report
            .findings
            .iter()
            .filter(|f| f.severity == severity)
            .count();
        (severity, u64::try_from(count).unwrap_or(u64::MAX))
    })
}

/// The snippet as it may appear in output, bounded to [`MAX_SNIPPET_CHARS`].
fn bounded_snippet(finding: &Finding) -> Option<EscapedText> {
    finding
        .snippet
        .as_ref()
        .map(|s| s.bounded(MAX_SNIPPET_CHARS))
}

#[cfg(test)]
pub(crate) mod fixtures {
    use std::collections::BTreeSet;

    use crate::engine::{AnalysisMode, Report, ReportWarning, ScopeHeader};
    use crate::escape::EscapedText;
    use crate::finding::{Finding, Severity, SignalId};
    use crate::path::RepoPath;

    fn finding(severity: Severity, id: &str, path: &[u8]) -> Finding {
        Finding {
            severity,
            signal_id: SignalId::new(id).expect("valid id"),
            path: RepoPath::new(path.to_vec()).expect("valid path"),
            line: None,
            column: None,
            db_entry_id: None,
            message: "test message",
            snippet: None,
            command: None,
        }
    }

    /// A diff report exercising every optional field and escaping path.
    pub(crate) fn sample_report() -> Report {
        let mut tasks = finding(Severity::High, "SVK1001", b".vscode/tasks.json");
        tasks.line = Some(3);
        tasks.column = Some(7);
        tasks.db_entry_id = Some("ide.vscode.tasks-folder-open".to_owned());
        tasks.snippet = Some(EscapedText::from_untrusted(b"runOn: \x1b[31mfolderOpen"));
        let mut findings = BTreeSet::new();
        findings.insert(tasks);
        findings.insert(finding(Severity::Low, "SVK5005", b"a/.env"));
        findings.insert(finding(Severity::High, "SVK5004", b"z\"q.sh"));
        Report {
            scope: ScopeHeader {
                mode: AnalysisMode::Diff,
                base_oid: Some("b".repeat(40)),
                head_oid: "c".repeat(40),
                files_scanned: 12,
                files_skipped: 1,
                db_sha256: "d".repeat(64),
                config_source: "default",
                warnings: vec![ReportWarning::BaseEqualsHead],
            },
            findings,
            policy_fail_on: None,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::fixtures::sample_report;
    use super::{MAX_SNIPPET_CHARS, bounded_snippet, ordered_findings, severity_counts};
    use crate::escape::EscapedText;
    use crate::finding::Severity;

    #[test]
    fn orders_most_severe_first_and_keeps_paths_ascending() {
        let report = sample_report();
        let paths: Vec<&[u8]> = ordered_findings(&report)
            .iter()
            .map(|f| f.path.as_bytes())
            .collect();
        assert_eq!(
            paths,
            [&b".vscode/tasks.json"[..], &b"z\"q.sh"[..], &b"a/.env"[..]]
        );
    }

    #[test]
    fn counts_every_severity_even_when_zero() {
        let counts = severity_counts(&sample_report());
        assert_eq!(counts[0], (Severity::Critical, 0));
        assert_eq!(counts[1], (Severity::High, 2));
        assert_eq!(counts[3], (Severity::Low, 1));
    }

    #[test]
    fn bounds_long_snippets() {
        let mut report = sample_report();
        let mut long = report.findings.pop_last().expect("one finding");
        long.snippet = Some(EscapedText::from_untrusted(&[b'x'; 500]));
        let bounded = bounded_snippet(&long).expect("snippet");
        assert_eq!(bounded.as_str().chars().count(), MAX_SNIPPET_CHARS);
    }
}
