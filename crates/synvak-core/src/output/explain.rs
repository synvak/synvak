//! Renderers for `synvak explain` documents.
//!
//! Entries are shown through their canonical `synvak-db.json` form, so the
//! output uses exactly the strings published in the database.

use std::collections::BTreeMap;
use std::fmt::Write as _;

use synvak_db::canonical::Json;

use crate::analyzers::signals::SVK_AUTORUN_MATCH;
use crate::explain::{Explained, SignalInfo};

/// Fields shown in the header of an entry, so the generic listing skips them.
const ENTRY_HEADER_KEYS: [&str; 4] = ["id", "title", "status", "description"];

/// Renders `explained` as plain text ending in a single LF.
///
/// # Examples
///
/// ```
/// use synvak_core::Db;
/// use synvak_core::explain::explain;
/// use synvak_core::output::render_explain_text;
///
/// # fn main() -> Result<(), synvak_db::DbError> {
/// let db = Db::embedded()?;
/// if let Some(found) = explain(db, "SVK5005") {
///     assert!(render_explain_text(&found).starts_with("SVK5005: "));
/// }
/// # Ok(())
/// # }
/// ```
#[must_use]
pub fn render_explain_text(explained: &Explained<'_>) -> String {
    let mut out = String::new();
    match explained {
        Explained::Signal(info) => {
            let _ = writeln!(out, "{}: {}", info.id, info.title);
            let _ = writeln!(out, "kind:     signal");
            let _ = writeln!(out, "status:   {}", info.status.as_str());
            let _ = writeln!(out, "severity: {}", info.severity);
            let _ = writeln!(out, "\n{}", info.description);
        }
        Explained::Entry { entry, severity } => {
            let _ = writeln!(out, "{}: {}", entry.id, entry.title);
            let _ = writeln!(
                out,
                "kind:     synvak-db entry (reported as {SVK_AUTORUN_MATCH})"
            );
            if let Json::Obj(fields) = entry.to_canonical_json() {
                let status = fields.get("status").map_or_else(String::new, inline);
                let _ = writeln!(out, "status:   {status}");
                let _ = writeln!(out, "severity: {severity}");
                let _ = writeln!(out, "\n{}\n", entry.description);
                write_fields(&mut out, &fields);
            }
        }
    }
    out
}

/// Renders `explained` as canonical JSON with a single trailing LF.
///
/// # Examples
///
/// ```
/// use synvak_core::Db;
/// use synvak_core::explain::explain;
/// use synvak_core::output::render_explain_json;
///
/// # fn main() -> Result<(), synvak_db::DbError> {
/// let db = Db::embedded()?;
/// if let Some(found) = explain(db, "SVK1001") {
///     assert!(render_explain_json(&found).contains("\"kind\":\"signal\""));
/// }
/// # Ok(())
/// # }
/// ```
#[must_use]
pub fn render_explain_json(explained: &Explained<'_>) -> String {
    let mut root = BTreeMap::new();
    root.insert("engine_version", text(crate::ENGINE_VERSION));
    match explained {
        Explained::Signal(info) => {
            root.insert("kind", text("signal"));
            root.insert("signal", signal(info));
        }
        Explained::Entry { entry, severity } => {
            root.insert("kind", text("db_entry"));
            root.insert("db_schema_version", text(synvak_db::SCHEMA_VERSION));
            root.insert("signal_id", text(SVK_AUTORUN_MATCH));
            root.insert("severity", text(severity.as_str()));
            root.insert("entry", entry.to_canonical_json());
        }
    }
    Json::Obj(root).to_canonical()
}

fn text(value: &str) -> Json {
    Json::Str(value.to_owned())
}

fn signal(info: &SignalInfo) -> Json {
    let mut obj = BTreeMap::new();
    obj.insert("id", text(info.id));
    obj.insert("status", text(info.status.as_str()));
    obj.insert("title", text(info.title));
    obj.insert("description", text(info.description));
    obj.insert("severity", text(info.severity));
    Json::Obj(obj)
}

/// Lists the remaining canonical fields: scalars and lists inline, lists of
/// objects one per line. Empty values are left out.
fn write_fields(out: &mut String, fields: &BTreeMap<&'static str, Json>) {
    for (key, value) in fields {
        if ENTRY_HEADER_KEYS.contains(key) {
            continue;
        }
        match value {
            Json::Arr(items) if items.is_empty() => {}
            Json::Arr(items) if items.iter().all(|i| matches!(i, Json::Obj(_))) => {
                let _ = writeln!(out, "{key}:");
                for item in items {
                    let _ = writeln!(out, "  - {}", inline(item));
                }
            }
            _ => {
                let _ = writeln!(out, "{key}: {}", inline(value));
            }
        }
    }
}

fn inline(value: &Json) -> String {
    match value {
        Json::Bool(b) => b.to_string(),
        Json::Int(n) => n.to_string(),
        Json::Str(s) => s.clone(),
        Json::Arr(items) => {
            let parts: Vec<String> = items.iter().map(inline).collect();
            format!("[{}]", parts.join(", "))
        }
        Json::Obj(map) => {
            let parts: Vec<String> = map
                .iter()
                .map(|(k, v)| format!("{k}: {}", inline(v)))
                .collect();
            parts.join(", ")
        }
    }
}

#[cfg(test)]
mod tests {
    use synvak_db::Db;

    use super::{render_explain_json, render_explain_text};
    use crate::explain::explain;

    #[test]
    fn renders_a_signal() {
        let db = Db::embedded().expect("db");
        let found = explain(db, "SVK5004").expect("signal");
        let doc = render_explain_text(&found);
        assert!(doc.starts_with("SVK5004: unexpected git file mode (A7)\nkind:     signal\n"));
        assert!(doc.ends_with(".\n"));
        let json = render_explain_json(&found);
        assert!(json.contains("\"kind\":\"signal\""));
        assert!(json.contains("\"id\":\"SVK5004\""));
    }

    #[test]
    fn renders_an_entry_from_its_canonical_form() {
        let db = Db::embedded().expect("db");
        let found = explain(db, "shell.direnv.envrc").expect("entry");
        let doc = render_explain_text(&found);
        assert!(doc.starts_with(
            "shell.direnv.envrc: direnv loads .envrc before each shell prompt\n\
             kind:     synvak-db entry (reported as SVK1001)\n\
             status:   active\n\
             severity: high\n"
        ));
        assert!(doc.contains("\npaths: [**/.envrc]\n"));
        assert!(
            doc.contains("\ntools:\n  - gate: trust, name: direnv, trigger: auto_after_consent\n")
        );
        assert!(doc.contains(
            "  - checked_at: 2026-12-05, kind: official_doc, url: https://direnv.net/\n"
        ));
        let json = render_explain_json(&found);
        assert!(json.contains("\"kind\":\"db_entry\""));
        assert!(json.contains("\"severity\":\"high\",\"signal_id\":\"SVK1001\""));
    }
}
