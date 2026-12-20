//! Strict TOML parser and policy validator for `synvak.toml` (ADR-0007 §3).

use serde::Deserialize;

use super::date::ExpiryDate;
use super::{
    ConfigError, IgnoreRule, MAX_CONFIG_FILE_BYTES, MAX_GLOB_LEN, MAX_IGNORE_RULES,
    MAX_PATHS_PER_RULE, MAX_REASON_CHARS, is_protected_signal,
};
use crate::analyzers::glob::is_valid_glob;
use crate::escape::is_hidden_or_control;
use crate::finding::{Severity, SignalId};

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawConfig {
    fail_on: Option<String>,
    #[serde(default)]
    ignore: Vec<RawIgnoreRule>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawIgnoreRule {
    signal_id: Option<String>,
    db_entry_id: Option<String>,
    #[serde(default)]
    paths: Vec<String>,
    expires: Option<String>,
    reason: String,
}

pub(super) fn parse_config(
    bytes: &[u8],
) -> Result<(Option<Severity>, Vec<IgnoreRule>), ConfigError> {
    if u64::try_from(bytes.len()).unwrap_or(u64::MAX) > MAX_CONFIG_FILE_BYTES {
        return Err(ConfigError::TooLarge);
    }
    let text = std::str::from_utf8(bytes).map_err(|_| ConfigError::InvalidUtf8)?;
    // `toml` caps dotted-key length and inline-table depth at 80 each, but
    // combined they nest thousands of levels and overflow the stack, even while
    // dropping a rejected document. This must run before any `toml` call.
    if text.contains('{') {
        return Err(ConfigError::InlineTable);
    }
    if toml_has_hidden_chars(text) {
        return Err(ConfigError::HiddenChars);
    }
    let raw: RawConfig = toml::from_str(text).map_err(|_| ConfigError::Syntax)?;
    let fail_on = match raw.fail_on.as_deref() {
        None => None,
        Some(value) => parse_fail_on(value)?,
    };
    if raw.ignore.len() > MAX_IGNORE_RULES {
        return Err(ConfigError::TooManyRules);
    }
    let mut rules = Vec::with_capacity(raw.ignore.len());
    for raw_rule in raw.ignore {
        rules.push(validate_rule(raw_rule)?);
    }
    Ok((fail_on, rules))
}

fn validate_rule(raw: RawIgnoreRule) -> Result<IgnoreRule, ConfigError> {
    let reason = raw.reason.trim();
    if reason.is_empty() {
        return Err(ConfigError::EmptyReason);
    }
    if reason.chars().count() > MAX_REASON_CHARS {
        return Err(ConfigError::ReasonTooLong);
    }
    if raw.reason.chars().any(char::is_control) {
        return Err(ConfigError::HiddenChars);
    }
    if raw.signal_id.is_none() && raw.db_entry_id.is_none() {
        return Err(ConfigError::EmptyRule);
    }
    let signal_id = match raw.signal_id {
        None => None,
        Some(ref id_str) => {
            let id = SignalId::new(id_str).map_err(|_| ConfigError::InvalidSignalId)?;
            if is_protected_signal(&id) {
                return Err(ConfigError::ProtectedSignal);
            }
            Some(id)
        }
    };
    let db_entry_id = match raw.db_entry_id {
        None => None,
        Some(id) => {
            if !is_valid_db_entry_id(&id) {
                return Err(ConfigError::InvalidDbEntryId);
            }
            Some(id)
        }
    };
    if db_entry_id.is_none() && raw.paths.is_empty() {
        return Err(ConfigError::MissingPaths);
    }
    if raw.paths.len() > MAX_PATHS_PER_RULE {
        return Err(ConfigError::TooManyPaths);
    }
    for glob in &raw.paths {
        if glob.len() > MAX_GLOB_LEN || !is_valid_glob(glob) {
            return Err(ConfigError::InvalidPathGlob);
        }
    }
    let expires = raw.expires.as_deref().map(ExpiryDate::parse).transpose()?;
    Ok(IgnoreRule {
        signal_id,
        db_entry_id,
        paths: raw.paths,
        expires,
        reason: reason.to_owned(),
    })
}

fn parse_fail_on(value: &str) -> Result<Option<Severity>, ConfigError> {
    match value {
        "none" => Ok(None),
        "info" => Ok(Some(Severity::Info)),
        "low" => Ok(Some(Severity::Low)),
        "medium" => Ok(Some(Severity::Medium)),
        "high" => Ok(Some(Severity::High)),
        "critical" => Ok(Some(Severity::Critical)),
        _ => Err(ConfigError::InvalidFailOn),
    }
}

/// Matches the `synvak-db` entry id format (`^[a-z0-9]+(\.[a-z0-9-]+){2}$`, <= 128 bytes).
fn is_valid_db_entry_id(id: &str) -> bool {
    if id.is_empty() || id.len() > 128 {
        return false;
    }
    let parts: Vec<&str> = id.split('.').collect();
    let lower_digit = |c: u8| c.is_ascii_lowercase() || c.is_ascii_digit();
    parts.len() == 3
        && parts.iter().all(|p| !p.is_empty())
        && parts[0].bytes().all(lower_digit)
        && parts[1..]
            .iter()
            .all(|p| p.bytes().all(|c| lower_digit(c) || c == b'-'))
}

/// Rejects control, bidi, and invisible characters in raw TOML text (allowing
/// LF, TAB, and CRLF line endings) and in all decoded TOML keys/strings.
fn toml_has_hidden_chars(text: &str) -> bool {
    fn is_forbidden_char(c: char) -> bool {
        !matches!(c, '\n' | '\t') && is_hidden_or_control(c)
    }

    fn raw_has_hidden(s: &str) -> bool {
        let mut chars = s.chars().peekable();
        while let Some(c) = chars.next() {
            // Permit Windows CRLF line endings, but reject bare CR.
            if c == '\r' {
                if chars.peek() != Some(&'\n') {
                    return true;
                }
                continue;
            }
            if is_forbidden_char(c) {
                return true;
            }
        }
        false
    }

    fn walk_decoded(value: &toml::Value) -> bool {
        match value {
            toml::Value::String(s) => s.chars().any(is_forbidden_char),
            toml::Value::Array(items) => items.iter().any(walk_decoded),
            toml::Value::Table(table) => table
                .iter()
                .any(|(k, v)| k.chars().any(is_forbidden_char) || walk_decoded(v)),
            _ => false,
        }
    }

    raw_has_hidden(text)
        || text.parse::<toml::Table>().is_ok_and(|t| {
            t.iter()
                .any(|(k, v)| k.chars().any(is_forbidden_char) || walk_decoded(v))
        })
}
