//! Versioned canonical `json` renderer (ADR-0009 §2).
//!
//! Every field that carries repository-controlled bytes is prefixed with
//! `untrusted_` so consumers can tell engine metadata from attacker input.

use std::collections::BTreeMap;

use synvak_db::canonical::{Json, MAX_SAFE_INT};

use super::{REPORT_SCHEMA_VERSION, bounded_snippet, ordered_findings, severity_counts};
use crate::engine::{Report, ScopeHeader};
use crate::finding::Finding;

/// Renders `report` as RFC 8785 canonical JSON with a single trailing LF.
///
/// # Examples
///
/// ```
/// use std::collections::BTreeSet;
///
/// use synvak_core::output::render_json;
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
/// let doc = render_json(&report);
/// assert!(doc.starts_with('{') && doc.ends_with("}\n"));
/// ```
#[must_use]
pub fn render_json(report: &Report) -> String {
    let mut root = BTreeMap::new();
    root.insert("engine_version", text(crate::ENGINE_VERSION));
    root.insert("report_schema_version", text(REPORT_SCHEMA_VERSION));
    root.insert("db_schema_version", text(synvak_db::SCHEMA_VERSION));
    root.insert("scope", scope(&report.scope));
    root.insert("summary", summary(report));
    root.insert(
        "warnings",
        Json::Arr(
            report
                .scope
                .warnings
                .iter()
                .map(|w| {
                    let mut obj = BTreeMap::new();
                    obj.insert("code", text(w.code()));
                    obj.insert("message", text(w.as_str()));
                    Json::Obj(obj)
                })
                .collect(),
        ),
    );
    root.insert(
        "findings",
        Json::Arr(ordered_findings(report).into_iter().map(finding).collect()),
    );
    Json::Obj(root).to_canonical()
}

fn text(value: &str) -> Json {
    Json::Str(value.to_owned())
}

/// Counts beyond `MAX_SAFE_INT` cannot occur in practice; saturating keeps the
/// output valid I-JSON instead of panicking if they ever did.
fn int(value: u64) -> Json {
    Json::Int(i64::try_from(value).map_or(MAX_SAFE_INT, |v| v.min(MAX_SAFE_INT)))
}

fn scope(scope: &ScopeHeader) -> Json {
    let mut obj = BTreeMap::new();
    obj.insert("mode", text(scope.mode.as_str()));
    if let Some(base) = &scope.base_oid {
        obj.insert("base_oid", text(base));
    }
    obj.insert("head_oid", text(&scope.head_oid));
    obj.insert("files_scanned", int(scope.files_scanned));
    obj.insert("files_skipped", int(scope.files_skipped));
    obj.insert("db_sha256", text(&scope.db_sha256));
    obj.insert("config_source", text(scope.config_source));
    Json::Obj(obj)
}

fn summary(report: &Report) -> Json {
    let mut obj = BTreeMap::new();
    let mut total = 0u64;
    for (severity, count) in severity_counts(report) {
        total = total.saturating_add(count);
        obj.insert(severity.as_str(), int(count));
    }
    obj.insert("total", int(total));
    Json::Obj(obj)
}

fn finding(f: &Finding) -> Json {
    let mut obj = BTreeMap::new();
    obj.insert("severity", text(f.severity.as_str()));
    obj.insert("signal_id", text(f.signal_id.as_str()));
    obj.insert("message", text(f.message));
    obj.insert("untrusted_path", text(f.path.to_escaped_text().as_str()));
    if let Some(line) = f.line {
        obj.insert("line", int(u64::from(line)));
    }
    if let Some(column) = f.column {
        obj.insert("column", int(u64::from(column)));
    }
    if let Some(entry) = &f.db_entry_id {
        obj.insert("db_entry_id", text(entry));
    }
    if let Some(snippet) = bounded_snippet(f) {
        obj.insert("untrusted_snippet", text(snippet.as_str()));
    }
    Json::Obj(obj)
}

#[cfg(test)]
mod tests {
    use super::render_json;
    use crate::output::fixtures::sample_report;

    #[test]
    fn renders_the_sample_report_canonically() {
        let doc = render_json(&sample_report());
        let expected = concat!(
            "{\"db_schema_version\":\"1.0\",",
            "\"engine_version\":\"",
            env!("CARGO_PKG_VERSION"),
            "\",",
            "\"findings\":[",
            "{\"column\":7,\"db_entry_id\":\"ide.vscode.tasks-folder-open\",\"line\":3,",
            "\"message\":\"test message\",\"severity\":\"high\",\"signal_id\":\"SVK1001\",",
            "\"untrusted_path\":\".vscode/tasks.json\",",
            "\"untrusted_snippet\":\"runOn: \\\\x1b[31mfolderOpen\"},",
            "{\"message\":\"test message\",\"severity\":\"high\",\"signal_id\":\"SVK5004\",",
            "\"untrusted_path\":\"z\\\"q.sh\"},",
            "{\"message\":\"test message\",\"severity\":\"low\",\"signal_id\":\"SVK5005\",",
            "\"untrusted_path\":\"a/.env\"}],",
            "\"report_schema_version\":\"1.0\",",
            "\"scope\":{\"base_oid\":\"bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb\",",
            "\"config_source\":\"default\",",
            "\"db_sha256\":\"dddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddd\",",
            "\"files_scanned\":12,\"files_skipped\":1,",
            "\"head_oid\":\"cccccccccccccccccccccccccccccccccccccccc\",\"mode\":\"diff\"},",
            "\"summary\":{\"critical\":0,\"high\":2,\"info\":0,\"low\":1,\"medium\":0,\"total\":3},",
            "\"warnings\":[{\"code\":\"base_equals_head\",",
            "\"message\":\"base_oid equals head_oid; diff is empty\"}]}\n",
        );
        assert_eq!(doc, expected);
    }

    #[test]
    fn omits_base_oid_in_audit_mode() {
        let mut report = sample_report();
        report.scope.mode = crate::engine::AnalysisMode::Audit;
        report.scope.base_oid = None;
        let doc = render_json(&report);
        assert!(!doc.contains("base_oid\":"));
        assert!(doc.contains("\"mode\":\"audit\""));
    }
}
