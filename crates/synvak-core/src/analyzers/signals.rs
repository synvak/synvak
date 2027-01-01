//! Permanent `SVKdddd` signal identifiers and severity derivation (ADR-0009).

use synvak_db::schema::{Effect, Entry, Gate, Status, Trigger};

use crate::escape::EscapedText;
use crate::finding::{CommandMark, Finding, Severity, SignalId};
use crate::parsers::{JsonErrorKind, JsonMode};
use crate::path::RepoPath;

/// Autorun or execution trigger matched a `synvak-db` entry.
pub const SVK_AUTORUN_MATCH: &str = "SVK1001";
/// Duplicate object key in JSON/JSONC (X22).
pub const SVK_DUPLICATE_KEY: &str = "SVK5001";
/// Same-path ASCII case collision across directory entries.
pub const SVK_CASE_COLLISION: &str = "SVK5002";
/// Symlink resolution anomaly (escape, cycle, invalid/oversized target, dangling).
pub const SVK_SYMLINK_ANOMALY: &str = "SVK5003";
/// Unexpected or executable git file mode (A7).
pub const SVK_SUSPICIOUS_MODE: &str = "SVK5004";
/// Sensitive filename or credential file (D2).
pub const SVK_SENSITIVE_FILENAME: &str = "SVK5005";
/// `.gitattributes` review-evasion or git driver hook directive (A9).
pub const SVK_GITATTRIBUTES_EVASION: &str = "SVK5006";
/// Tier 1 file could not be analyzed (parse error or size budget exceeded).
pub const SVK_UNANALYZED_FILE: &str = "SVK9002";
/// Git tree entry skipped during walk (`BadName`, `GitDir`, or `TooDeep`).
pub const SVK_UNANALYZED_TREE_ENTRY: &str = "SVK9003";
/// `synvak.toml` policy file added, modified, removed, or replaced in a `diff`.
pub const SVK_CONFIG_TAMPER: &str = "SVK9004";
/// `synvak.toml` `[[ignore]]` rule expired, exceeds 365 days, or lacks a base commit date.
pub const SVK_CONFIG_EXPIRY: &str = "SVK9005";

/// Constructs a validated [`SignalId`] from a built-in `SVK` constant.
#[must_use]
pub fn signal_id(raw: &'static str) -> SignalId {
    SignalId::new(raw).unwrap_or_else(|_| unreachable!("built-in SVK constant must be valid"))
}

/// Derives deterministic finding [`Severity`] from an [`Entry`]'s objective facts.
#[must_use]
pub fn entry_severity(entry: &Entry) -> Severity {
    if entry.status != Status::Active {
        return Severity::Info;
    }
    if entry.effect == Effect::AgentInstruction {
        return Severity::Low;
    }

    let mut worst = Severity::Low;
    for tool in &entry.tools {
        let s = match (tool.trigger, tool.gate) {
            (Trigger::Auto, Gate::None) => Severity::Critical,
            (Trigger::Auto | Trigger::AutoAfterConsent, _) => Severity::High,
            (Trigger::ConventionalCommand, Gate::OptIn) => Severity::Low,
            (Trigger::ConventionalCommand, _) => Severity::Medium,
        };
        if s > worst {
            worst = s;
        }
    }
    worst
}

/// Returns the fail-closed severity floor for an unanalyzed Tier 1 path
/// matching `entries` (ADR-0009 §4): `Severity::Critical` if any matched entry
/// derives `Severity::Critical` (`auto` + `none`, direct execution), otherwise `Severity::High`.
#[must_use]
pub fn unanalyzed_severity_for(entries: &[&Entry]) -> Severity {
    if entries
        .iter()
        .any(|e| entry_severity(e) == Severity::Critical)
    {
        Severity::Critical
    } else {
        Severity::High
    }
}

/// Builds a finding tied to a matched [`Entry`].
#[must_use]
pub fn entry_finding(entry: &Entry, path: RepoPath, command: Option<CommandMark>) -> Finding {
    Finding {
        severity: entry_severity(entry),
        signal_id: signal_id(SVK_AUTORUN_MATCH),
        path,
        line: None,
        column: None,
        db_entry_id: Some(entry.id.clone()),
        message: "repository configuration matches known execution trigger",
        snippet: None,
        command,
    }
}

/// Builds a finding without line/column/snippet metadata.
#[must_use]
pub fn simple_finding(
    severity: Severity,
    svk: &'static str,
    path: RepoPath,
    message: &'static str,
) -> Finding {
    Finding {
        severity,
        signal_id: signal_id(svk),
        path,
        line: None,
        column: None,
        db_entry_id: None,
        message,
        snippet: None,
        command: None,
    }
}

/// Builds a finding with optional source location and untrusted snippet.
#[must_use]
pub fn located_finding(
    severity: Severity,
    svk: &'static str,
    path: RepoPath,
    line: Option<u32>,
    column: Option<u32>,
    message: &'static str,
    snippet: Option<EscapedText>,
) -> Finding {
    Finding {
        severity,
        signal_id: signal_id(svk),
        path,
        line,
        column,
        db_entry_id: None,
        message,
        snippet,
        command: None,
    }
}

/// Message for a strict JSON config with a syntax error, which its tool rejects.
pub(crate) const MALFORMED_JSON_MSG: &str = "tier-1 strict JSON syntax error";

/// Returns the message for a config that failed to parse.
///
/// The real tool may still read a JSONC file with errors, one past a parser
/// limit, or one with a leading BOM, invalid UTF-8, or a lone surrogate (an
/// `InvalidEscape` that `JSON.parse` accepts), so none of them is called
/// malformed.
pub(super) fn json_error_message(
    mode: JsonMode,
    kind: JsonErrorKind,
    bytes: &[u8],
) -> &'static str {
    match (mode, kind) {
        _ if bytes.starts_with(b"\xef\xbb\xbf") => "tier-1 JSON/JSONC parse failure",
        (JsonMode::Jsonc, _)
        | (
            _,
            JsonErrorKind::MaxDepthExceeded
            | JsonErrorKind::MaxNodesExceeded
            | JsonErrorKind::InvalidUtf8
            | JsonErrorKind::InvalidEscape,
        ) => "tier-1 JSON/JSONC parse failure",
        _ => MALFORMED_JSON_MSG,
    }
}

/// Builds the `SVK9002` finding for a config that failed to parse. Every
/// analyzer emits the same one, so the sink keeps only one per file.
pub(super) fn parse_error_finding(
    severity: Severity,
    path: RepoPath,
    line: u32,
    column: u32,
    message: &'static str,
) -> Finding {
    let (line, column) = (Some(line), Some(column));
    located_finding(
        severity,
        SVK_UNANALYZED_FILE,
        path,
        line,
        column,
        message,
        None,
    )
}

/// Returns `true` if `name` matches a known sensitive or credential filename (D2).
#[must_use]
pub fn is_sensitive_filename(name: &[u8]) -> bool {
    let lower: Vec<u8> = name.iter().map(u8::to_ascii_lowercase).collect();
    let s = lower.as_slice();
    if s == b".env" {
        return true;
    }
    if let Some(rest) = s.strip_prefix(b".env.") {
        // Templates are named by their LAST suffix (`.env.local.example`,
        // `.env.production.sample`); `.env.example.local` is a real env file.
        let last = rest.rsplit(|&b| b == b'.').next().unwrap_or(rest);
        return !matches!(last, b"example" | b"sample" | b"template" | b"dist");
    }
    matches!(
        s,
        b".npmrc"
            | b".pypirc"
            | b".netrc"
            | b".htpasswd"
            | b"id_rsa"
            | b"id_ed25519"
            | b"id_ecdsa"
            | b"id_dsa"
    ) || s.ends_with(b".pem")
        || s.ends_with(b".key")
        || s.ends_with(b".p12")
        || s.ends_with(b".pfx")
}

#[cfg(test)]
mod tests {
    use super::{
        SVK_AUTORUN_MATCH, SVK_CASE_COLLISION, SVK_CONFIG_EXPIRY, SVK_CONFIG_TAMPER,
        SVK_DUPLICATE_KEY, SVK_GITATTRIBUTES_EVASION, SVK_SENSITIVE_FILENAME, SVK_SUSPICIOUS_MODE,
        SVK_SYMLINK_ANOMALY, SVK_UNANALYZED_FILE, SVK_UNANALYZED_TREE_ENTRY, is_sensitive_filename,
        signal_id,
    };

    #[test]
    fn env_templates_are_excluded_by_their_last_suffix() {
        for name in [
            ".env.example",
            ".env.local.example",
            ".env.production.sample",
            ".ENV.Staging.Template",
            ".env.test.dist",
        ] {
            assert!(!is_sensitive_filename(name.as_bytes()), "{name}");
        }
        for name in [
            ".env",
            ".env.local",
            ".env.example.local",
            ".env.example.",
            ".env.",
            ".env.examples",
            ".envrc.example",
        ] {
            let sensitive = name != ".envrc.example";
            assert_eq!(is_sensitive_filename(name.as_bytes()), sensitive, "{name}");
        }
    }

    #[test]
    fn agent_instruction_ranks_below_direct_launchers() {
        let db = synvak_db::Db::embedded().expect("embedded db");
        let rules = db
            .entries()
            .iter()
            .find(|e| e.id == "agent.cursor.rules")
            .expect("agent.cursor.rules entry");
        let hooks = db
            .entries()
            .iter()
            .find(|e| e.id == "agent.cursor.hooks")
            .expect("agent.cursor.hooks entry");

        assert_eq!(super::entry_severity(rules), crate::finding::Severity::Low);
        assert_eq!(
            super::entry_severity(hooks),
            crate::finding::Severity::Critical
        );
        assert_eq!(
            super::unanalyzed_severity_for(&[rules, hooks]),
            crate::finding::Severity::Critical
        );
    }

    #[test]
    fn all_builtin_signal_ids_are_valid() {
        for raw in [
            SVK_AUTORUN_MATCH,
            SVK_DUPLICATE_KEY,
            SVK_CASE_COLLISION,
            SVK_SYMLINK_ANOMALY,
            SVK_SUSPICIOUS_MODE,
            SVK_SENSITIVE_FILENAME,
            SVK_GITATTRIBUTES_EVASION,
            SVK_UNANALYZED_FILE,
            SVK_UNANALYZED_TREE_ENTRY,
            SVK_CONFIG_TAMPER,
            SVK_CONFIG_EXPIRY,
        ] {
            assert_eq!(signal_id(raw).as_str(), raw);
            // `synvak explain` must describe every id the engine can emit.
            assert!(
                crate::explain::SIGNALS.iter().any(|s| s.id == raw),
                "{raw} missing from explain::SIGNALS"
            );
        }
    }
}
