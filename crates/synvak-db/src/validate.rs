//! ADR-0005 rules that serde types alone cannot express.

use crate::canonical::MAX_SAFE_INT;
use crate::error::DbError;
use crate::rules::{
    has_duplicates, is_date, is_https_url, is_valid_glob, is_valid_id, is_valid_selector,
};
use crate::schema::{Entry, Evidence, Literal, Matcher, Status};

impl Entry {
    /// Parses and validates one `db/entries/**/*.toml` file.
    ///
    /// # Errors
    ///
    /// Returns [`DbError::Parse`] for malformed TOML, unknown fields, or wrong
    /// types (including floats), and [`DbError::Invalid`] when an ADR-0005 rule
    /// is violated.
    ///
    /// # Examples
    ///
    /// ```
    /// use synvak_db::{DbError, Entry};
    ///
    /// // A float where the schema expects a string is rejected at parse time.
    /// assert!(matches!(Entry::from_toml("id = 1.5"), Err(DbError::Parse { .. })));
    /// ```
    pub fn from_toml(text: &str) -> Result<Self, DbError> {
        let entry: Self = toml::from_str(text).map_err(|e| {
            // `message()` drops the location, so prefix the 1-based line.
            let line = e.span().map(|s| 1 + text[..s.start].matches('\n').count());
            DbError::Parse {
                message: match line {
                    Some(n) => format!("line {n}: {}", e.message()),
                    None => e.message().to_owned(),
                },
            }
        })?;
        entry.validate().map_err(|reason| DbError::Invalid {
            id: entry.id.clone(),
            reason,
        })?;
        Ok(entry)
    }

    fn validate(&self) -> Result<(), &'static str> {
        check(
            is_valid_id(&self.id),
            "id must match <category>.<tool>.<mechanism>",
        )?;
        check(!self.title.trim().is_empty(), "title is empty")?;
        check(!self.description.trim().is_empty(), "description is empty")?;
        check(!self.platforms.is_empty(), "platforms is empty")?;
        check(!has_duplicates(&self.platforms), "platforms has duplicates")?;
        check(!self.paths.is_empty(), "paths is empty")?;
        check(!has_duplicates(&self.paths), "paths has duplicates")?;
        check(
            self.paths.iter().all(|p| is_valid_glob(p)),
            "path outside closed glob grammar",
        )?;
        check(!self.tools.is_empty(), "tools is empty")?;
        check(
            self.tools.iter().all(|t| !t.name.is_empty()),
            "tool name is empty",
        )?;
        let names: Vec<&str> = self.tools.iter().map(|t| t.name.as_str()).collect();
        check(!has_duplicates(&names), "tool names must be unique")?;
        check(
            self.matchers.iter().all(is_valid_matcher),
            "invalid matcher",
        )?;
        check(
            self.script_ref_fields.iter().all(|s| is_valid_selector(s)),
            "invalid script_ref_fields selector",
        )?;
        check(
            !self.evidence.is_empty(),
            "at least one evidence entry is required",
        )?;
        check(
            self.evidence.iter().all(is_valid_evidence),
            "evidence needs https:// URLs and YYYY-MM-DD checked_at",
        )?;
        if let Some(builtin) = &self.builtin {
            check(!builtin.is_empty(), "builtin is empty")?;
            let has_notes = self
                .detection_notes
                .as_deref()
                .is_some_and(|n| !n.trim().is_empty());
            check(has_notes, "builtin requires detection_notes")?;
        }
        self.validate_status()
    }

    // Lifecycle fields are only allowed with their status so no entry carries
    // contradictory metadata (an active entry with an `until` version).
    fn validate_status(&self) -> Result<(), &'static str> {
        match self.status {
            Status::Active => check(
                self.until.is_none() && self.superseded_by.is_none(),
                "active entries cannot set until or superseded_by",
            ),
            Status::Historical => {
                check(self.until.is_some(), "historical entries require until")?;
                check(
                    self.superseded_by.is_none(),
                    "historical entries cannot set superseded_by",
                )
            }
            Status::Deprecated => {
                let target = self.superseded_by.as_deref().unwrap_or_default();
                check(
                    is_valid_id(target) && target != self.id,
                    "deprecated entries require a valid superseded_by id",
                )
            }
        }
    }
}

fn check(ok: bool, reason: &'static str) -> Result<(), &'static str> {
    if ok { Ok(()) } else { Err(reason) }
}

fn is_valid_matcher(matcher: &Matcher) -> bool {
    match matcher {
        Matcher::FilePresence {} => true,
        Matcher::KeyExists { selector } => is_valid_selector(selector),
        Matcher::KeyEquals { selector, values } => {
            // Larger integers lose precision in JSON consumers (I-JSON, RFC 7493).
            let safe = |l: &Literal| !matches!(l, Literal::Int(n) if n.unsigned_abs() > MAX_SAFE_INT.unsigned_abs());
            values.iter().all(safe) && is_valid_selector(selector) && !values.is_empty()
        }
        Matcher::KeyNameMatches { selector, names } => {
            is_valid_selector(selector) && !names.is_empty() && names.iter().all(|n| !n.is_empty())
        }
    }
}

fn is_valid_evidence(evidence: &Evidence) -> bool {
    is_https_url(&evidence.url)
        && evidence.archive_url.as_deref().is_none_or(is_https_url)
        && is_date(&evidence.checked_at)
}

#[cfg(test)]
mod tests {
    use crate::error::DbError;
    use crate::schema::{Entry, Literal, Matcher};

    const VALID: &str = r#"
id = "ide.vscode.tasks-folder-open"
status = "active"
title = "VS Code task runs on folder open"
description = "A task with runOptions.runOn = folderOpen runs when the folder opens."
format = "jsonc"
execution_context = "host"
platforms = ["linux", "macos", "windows"]
paths = [".vscode/tasks.json"]

[[tools]]
name = "vscode"
trigger = "auto_after_consent"
gate = "trust"

[[match]]
kind = "key_equals"
selector = ["tasks", "[]", "runOptions", "runOn"]
values = ["folderOpen"]

[[evidence]]
url = "https://code.visualstudio.com/docs/editor/tasks"
kind = "official_doc"
checked_at = "2026-12-04"
"#;

    fn invalid_reason(text: &str) -> &'static str {
        match Entry::from_toml(text) {
            Err(DbError::Invalid { reason, .. }) => reason,
            other => panic!("expected DbError::Invalid, got {other:?}"),
        }
    }

    #[test]
    fn parses_valid_entry() {
        let entry = Entry::from_toml(VALID).expect("valid entry");
        assert_eq!(entry.id, "ide.vscode.tasks-folder-open");
        assert_eq!(
            entry.matchers,
            vec![Matcher::KeyEquals {
                selector: vec![
                    "tasks".into(),
                    "[]".into(),
                    "runOptions".into(),
                    "runOn".into()
                ],
                values: vec![Literal::Str("folderOpen".into())],
            }]
        );
    }

    #[test]
    fn rejects_unknown_fields_floats_and_bad_matcher_kinds() {
        for text in [
            format!("{VALID}\nseverity = \"high\"\n"),
            VALID.replace("values = [\"folderOpen\"]", "values = [1.5]"),
            VALID.replace("kind = \"key_equals\"", "kind = \"regex\""),
            VALID.replace("gate = \"trust\"", "gate = \"trust\"\nscope = \"x\""),
            VALID.replace("kind = \"key_equals\"", "kind = \"file_presence\""),
        ] {
            assert!(
                matches!(Entry::from_toml(&text), Err(DbError::Parse { .. })),
                "{text}"
            );
        }
    }

    #[test]
    fn parse_errors_report_the_line() {
        let text = VALID.replace("format = \"jsonc\"", "format = 1");
        match Entry::from_toml(&text) {
            Err(DbError::Parse { message }) => {
                assert!(message.starts_with("line 6: "), "{message}")
            }
            other => panic!("expected DbError::Parse, got {other:?}"),
        }
    }

    #[test]
    fn enforces_lifecycle_and_evidence_rules() {
        // Integers above 2^53 - 1 lose precision in JSON consumers.
        let big = VALID.replace("values = [\"folderOpen\"]", "values = [9007199254740992]");
        assert_eq!(invalid_reason(&big), "invalid matcher");

        let historical = VALID.replace("status = \"active\"", "status = \"historical\"");
        assert_eq!(
            invalid_reason(&historical),
            "historical entries require until"
        );

        let deprecated = VALID.replace("status = \"active\"", "status = \"deprecated\"");
        assert_eq!(
            invalid_reason(&deprecated),
            "deprecated entries require a valid superseded_by id"
        );

        let http = VALID.replace("https://code", "http://code");
        assert_eq!(
            invalid_reason(&http),
            "evidence needs https:// URLs and YYYY-MM-DD checked_at"
        );

        let builtin = VALID.replace("paths = [", "builtin = \"x\"\npaths = [");
        assert_eq!(invalid_reason(&builtin), "builtin requires detection_notes");
    }
}
