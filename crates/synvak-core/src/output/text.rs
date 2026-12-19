//! Human-oriented `text` renderer (ADR-0009 §2).
//!
//! Layout: one-line summary, prominent warnings, the mandatory scope header,
//! then findings most severe first. Untrusted bytes only ever reach the
//! terminal through [`EscapedText`](crate::EscapedText).

use std::fmt::Write as _;

use super::{bounded_snippet, ordered_findings, severity_counts};
use crate::engine::Report;
use crate::finding::{Finding, Severity};

/// Rendering options for [`render_text`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct TextOptions {
    /// Emit ANSI SGR colors on severity tags and warnings. The CLI decides this
    /// from `--color` and `NO_COLOR`; the renderer never inspects the host.
    pub color: bool,
}

/// Renders `report` as plain text ending in a single LF.
///
/// # Examples
///
/// ```
/// use std::collections::BTreeSet;
///
/// use synvak_core::output::{TextOptions, render_text};
/// use synvak_core::{AnalysisMode, Report, ScopeHeader};
///
/// let report = Report {
///     scope: ScopeHeader {
///         mode: AnalysisMode::Audit,
///         base_oid: None,
///         head_oid: "a".repeat(40),
///         files_scanned: 0,
///         files_skipped: 0,
///         db_sha256: "0".repeat(64),
///         config_source: "default",
///         warnings: Vec::new(),
///     },
///     findings: BTreeSet::new(),
///     policy_fail_on: None,
/// };
/// let doc = render_text(&report, TextOptions::default());
/// assert!(doc.starts_with("synvak audit: no findings\n"));
/// ```
#[must_use]
pub fn render_text(report: &Report, options: TextOptions) -> String {
    let mut out = String::new();
    write_summary(&mut out, report);
    for warning in &report.scope.warnings {
        let label = paint(options, "1;33", "WARNING:");
        let _ = writeln!(out, "{label} {}", warning.as_str());
    }
    write_scope(&mut out, report);
    if !report.findings.is_empty() {
        out.push_str("\nfindings:\n");
        for finding in ordered_findings(report) {
            write_finding(&mut out, finding, options);
        }
    }
    out
}

fn write_summary(out: &mut String, report: &Report) {
    let mode = report.scope.mode.as_str();
    let total = report.findings.len();
    if total == 0 {
        let _ = writeln!(out, "synvak {mode}: no findings");
        return;
    }
    let noun = if total == 1 { "finding" } else { "findings" };
    let counts: Vec<String> = severity_counts(report)
        .iter()
        .filter(|(_, count)| *count > 0)
        .map(|(severity, count)| format!("{count} {severity}"))
        .collect();
    let _ = writeln!(out, "synvak {mode}: {total} {noun} ({})", counts.join(", "));
}

fn write_scope(out: &mut String, report: &Report) {
    let scope = &report.scope;
    out.push_str("\nscope:\n");
    let _ = writeln!(out, "  mode:          {}", scope.mode.as_str());
    if let Some(base) = &scope.base_oid {
        let _ = writeln!(out, "  base_oid:      {base}");
    }
    let _ = writeln!(out, "  head_oid:      {}", scope.head_oid);
    let _ = writeln!(out, "  files_scanned: {}", scope.files_scanned);
    let _ = writeln!(out, "  files_skipped: {}", scope.files_skipped);
    let _ = writeln!(out, "  db_sha256:     {}", scope.db_sha256);
    let _ = writeln!(out, "  config_source: {}", scope.config_source);
}

fn write_finding(out: &mut String, f: &Finding, options: TextOptions) {
    let tag = paint(
        options,
        severity_sgr(f.severity),
        &format!("[{}]", f.severity),
    );
    let mut location = f.path.to_escaped_text().as_str().to_owned();
    if let Some(line) = f.line {
        let _ = write!(location, ":{line}");
        if let Some(column) = f.column {
            let _ = write!(location, ":{column}");
        }
    }
    let _ = writeln!(out, "  {tag} {} {location}", f.signal_id);
    let _ = writeln!(out, "      {}", f.message);
    if let Some(entry) = &f.db_entry_id {
        let _ = writeln!(out, "      db_entry: {entry}");
    }
    if let Some(snippet) = bounded_snippet(f) {
        let _ = writeln!(out, "      snippet:  {snippet}");
    }
}

const fn severity_sgr(severity: Severity) -> &'static str {
    match severity {
        Severity::Critical => "1;31",
        Severity::High => "31",
        Severity::Medium => "33",
        Severity::Low => "36",
        Severity::Info => "2",
    }
}

fn paint(options: TextOptions, sgr: &str, label: &str) -> String {
    if options.color {
        format!("\x1b[{sgr}m{label}\x1b[0m")
    } else {
        label.to_owned()
    }
}

#[cfg(test)]
mod tests {
    use super::{TextOptions, render_text};
    use crate::output::fixtures::sample_report;

    #[test]
    fn renders_the_sample_report() {
        let doc = render_text(&sample_report(), TextOptions::default());
        let expected = "\
synvak diff: 3 findings (2 high, 1 low)
WARNING: base_oid equals head_oid; diff is empty

scope:
  mode:          diff
  base_oid:      bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb
  head_oid:      cccccccccccccccccccccccccccccccccccccccc
  files_scanned: 12
  files_skipped: 1
  db_sha256:     dddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddd
  config_source: default

findings:
  [high] SVK1001 .vscode/tasks.json:3:7
      test message
      db_entry: ide.vscode.tasks-folder-open
      snippet:  runOn: \\x1b[31mfolderOpen
  [high] SVK5004 z\"q.sh
      test message
  [low] SVK5005 a/.env
      test message
";
        assert_eq!(doc, expected);
    }

    #[test]
    fn colors_only_when_asked() {
        let report = sample_report();
        let plain = render_text(&report, TextOptions { color: false });
        let colored = render_text(&report, TextOptions { color: true });
        assert!(!plain.contains('\x1b'));
        assert!(colored.contains("\x1b[31m[high]\x1b[0m"));
        assert!(colored.contains("\x1b[1;33mWARNING:\x1b[0m"));
    }

    #[test]
    fn singular_summary_and_no_findings_section() {
        let mut report = sample_report();
        while report.findings.len() > 1 {
            report.findings.pop_first();
        }
        let doc = render_text(&report, TextOptions::default());
        assert!(doc.starts_with("synvak diff: 1 finding (1 high)\n"));
        report.findings.clear();
        let empty = render_text(&report, TextOptions::default());
        assert!(empty.starts_with("synvak diff: no findings\n"));
        assert!(!empty.contains("findings:\n"));
    }
}
