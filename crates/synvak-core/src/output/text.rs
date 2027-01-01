//! Human-oriented `text` renderer (ADR-0009 §2).
//!
//! Layout: one-line summary, warnings, findings most severe first (who runs it,
//! when, which command, then ids), and the mandatory scope header last.
//! Untrusted bytes only ever reach the terminal through
//! [`EscapedText`](crate::EscapedText).

use std::fmt::Write as _;

use synvak_db::Db;
use synvak_db::schema::{Effect, Gate, Tool, Trigger};

use super::{bounded_snippet, ordered_findings, severity_counts};
use crate::engine::Report;
use crate::finding::{CommandMark, Finding, Severity};

/// Rendering options for [`render_text`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct TextOptions {
    /// Emit ANSI SGR colors on severity tags and warnings. The CLI decides this
    /// from `--color` and `NO_COLOR`; the renderer never inspects the host.
    pub color: bool,
}

/// Renders `report` as plain text ending in a single LF, using `db` for the
/// trusted entry title, tools, and trigger/gate wording.
///
/// # Examples
///
/// ```
/// use std::collections::BTreeSet;
///
/// use synvak_core::output::{TextOptions, render_text};
/// use synvak_core::{AnalysisMode, Report, ScopeHeader};
///
/// # fn main() -> Result<(), Box<dyn std::error::Error>> {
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
/// let db = synvak_core::Db::embedded()?;
/// let doc = render_text(&report, TextOptions::default(), db);
/// assert!(doc.starts_with("synvak audit: no findings\n"));
/// # Ok(())
/// # }
/// ```
#[must_use]
pub fn render_text(report: &Report, options: TextOptions, db: &Db) -> String {
    let mut out = String::new();
    write_summary(&mut out, report);
    for warning in &report.scope.warnings {
        let label = paint(options, "1;33", "WARNING:");
        let _ = writeln!(out, "{label} {}", warning.as_str());
    }
    if !report.findings.is_empty() {
        out.push_str("\nfindings:\n");
        let findings = ordered_findings(report);
        if findings.iter().any(|finding| has_excerpt(finding, db)) {
            out.push_str("excerpts can be incomplete; open the file before you trust it\n");
        }
        for finding in findings {
            write_finding(&mut out, finding, options, db);
        }
    }
    write_scope(&mut out, report);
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

fn write_finding(out: &mut String, f: &Finding, options: TextOptions, db: &Db) {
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
    let _ = writeln!(out, "  {tag} {location}");
    let entry = f
        .db_entry_id
        .as_deref()
        .and_then(|id| db.entries().iter().find(|entry| entry.id == id));
    match entry {
        Some(entry) => write_entry_finding(out, f, entry),
        None => write_plain_finding(out, f),
    }
}

fn write_plain_finding(out: &mut String, f: &Finding) {
    let _ = writeln!(out, "      {}", f.message);
    if let Some(snippet) = bounded_snippet(f) {
        let _ = writeln!(out, "      snippet:  {snippet}");
    }
    let _ = writeln!(out, "      id:    {}", f.signal_id);
}

fn has_excerpt(f: &Finding, db: &Db) -> bool {
    let Some(mark) = &f.command else {
        return false;
    };
    let Some(entry) = f
        .db_entry_id
        .as_deref()
        .and_then(|id| db.entries().iter().find(|entry| entry.id == id))
    else {
        return false;
    };
    !mark.text.as_str().is_empty() && entry.effect != Effect::AgentInstruction
}

fn write_entry_finding(out: &mut String, f: &Finding, entry: &synvak_db::Entry) {
    let _ = writeln!(out, "      {}", entry.title);
    if let Some(mark) = &f.command {
        if entry.effect != Effect::AgentInstruction && !mark.text.as_str().is_empty() {
            write_excerpt(out, mark);
        }
    } else if f.snippet.is_some() {
        let _ = writeln!(out, "      {}", f.message);
        if let Some(snippet) = bounded_snippet(f) {
            let _ = writeln!(out, "      snippet:  {snippet}");
        }
    }
    write_when(out, &entry.tools);
    let _ = writeln!(out, "      id:    {} {}", f.signal_id, entry.id);
}

fn write_excerpt(out: &mut String, mark: &CommandMark) {
    let _ = write!(out, "      excerpt:  {}", mark.text);
    if mark.cut {
        if !mark.text.as_str().ends_with("...") {
            out.push_str("...");
        }
        out.push_str(" (cut)");
    }
    out.push('\n');
    if mark.more > 0 {
        let noun = if mark.more == 1 {
            "command"
        } else {
            "commands"
        };
        let _ = writeln!(out, "             +{} more {noun}", mark.more);
    }
}

fn write_when(out: &mut String, tools: &[Tool]) {
    let mut groups: Vec<(&'static str, Vec<&str>)> = Vec::new();
    for tool in tools {
        let wording = when_wording(tool.trigger, tool.gate);
        if let Some((_, names)) = groups.iter_mut().find(|(word, _)| *word == wording) {
            names.push(tool.name.as_str());
        } else {
            groups.push((wording, vec![tool.name.as_str()]));
        }
    }
    for (index, (wording, names)) in groups.iter().enumerate() {
        let label = if index == 0 {
            "      when:  "
        } else {
            "             "
        };
        let _ = writeln!(out, "{label}{}: {wording}", names.join(", "));
    }
}

const fn when_wording(trigger: Trigger, gate: Gate) -> &'static str {
    match (trigger, gate) {
        (Trigger::Auto, Gate::None) => "automatically, without asking",
        (Trigger::Auto, Gate::Prompt) => "automatically, after a prompt",
        (Trigger::Auto, Gate::Trust) => "automatically, once the folder is trusted",
        (Trigger::Auto, Gate::OptIn) => "automatically, if enabled",
        (Trigger::AutoAfterConsent, Gate::None) => "automatically, after you consent",
        (Trigger::AutoAfterConsent, Gate::Prompt) => "automatically, after a prompt",
        (Trigger::AutoAfterConsent, Gate::Trust) => "automatically, once the folder is trusted",
        (Trigger::AutoAfterConsent, Gate::OptIn) => "automatically, once enabled",
        (Trigger::ConventionalCommand, Gate::None) => "when you run it",
        (Trigger::ConventionalCommand, Gate::Prompt) => "when you run it, after a prompt",
        (Trigger::ConventionalCommand, Gate::Trust) => {
            "when you run it, once the folder is trusted"
        }
        (Trigger::ConventionalCommand, Gate::OptIn) => "when you run it, if enabled",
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
    use synvak_db::Db;

    fn db() -> &'static Db {
        Db::embedded().expect("embedded db")
    }

    #[test]
    fn renders_the_sample_report() {
        let doc = render_text(&sample_report(), TextOptions::default(), db());
        let expected = "\
synvak diff: 3 findings (2 high, 1 low)
WARNING: base_oid equals head_oid; diff is empty

findings:
  [high] .vscode/tasks.json:3:7
      VS Code task runs on folder open
      test message
      snippet:  runOn: \\x1b[31mfolderOpen
      when:  vscode: automatically, once the folder is trusted
      id:    SVK1001 ide.vscode.tasks-folder-open
  [high] z\"q.sh
      test message
      id:    SVK5004
  [low] a/.env
      test message
      id:    SVK5005

scope:
  mode:          diff
  base_oid:      bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb
  head_oid:      cccccccccccccccccccccccccccccccccccccccc
  files_scanned: 12
  files_skipped: 1
  db_sha256:     dddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddd
  config_source: default
";
        assert_eq!(doc, expected);
    }

    #[test]
    fn colors_only_when_asked() {
        let report = sample_report();
        let plain = render_text(&report, TextOptions { color: false }, db());
        let colored = render_text(&report, TextOptions { color: true }, db());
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
        let doc = render_text(&report, TextOptions::default(), db());
        assert!(doc.starts_with("synvak diff: 1 finding (1 high)\n"));
        report.findings.clear();
        let empty = render_text(&report, TextOptions::default(), db());
        assert!(empty.starts_with("synvak diff: no findings\n"));
        assert!(!empty.contains("findings:\n"));
    }
}
