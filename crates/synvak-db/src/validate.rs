//! ADR-0005 rules that serde types alone cannot express.

use serde::de::DeserializeOwned;

use crate::canonical::MAX_SAFE_INT;
use crate::error::{DbError, InvalidReason as R};
use crate::rules::{
    has_duplicates, is_date, is_https_url, is_valid_glob, is_valid_id, is_valid_selector,
    toml_has_hidden_chars,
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
        let entry: Self = parse_toml(text)?;
        check(!toml_has_hidden_chars(text), R::HiddenCharacter)
            .and_then(|()| entry.validate())
            .map_err(|reason| DbError::Invalid {
                id: entry.id.clone(),
                reason,
            })?;
        Ok(entry)
    }

    fn validate(&self) -> Result<(), R> {
        check(is_valid_id(&self.id), R::BadId)?;
        check(!self.title.trim().is_empty(), R::EmptyTitle)?;
        check(!self.description.trim().is_empty(), R::EmptyDescription)?;
        check(!self.platforms.is_empty(), R::EmptyPlatforms)?;
        check(!has_duplicates(&self.platforms), R::DuplicatePlatforms)?;
        check(!self.paths.is_empty(), R::EmptyPaths)?;
        check(!has_duplicates(&self.paths), R::DuplicatePaths)?;
        check(self.paths.iter().all(|p| is_valid_glob(p)), R::BadGlob)?;
        check(!self.tools.is_empty(), R::EmptyTools)?;
        check(
            self.tools.iter().all(|t| !t.name.is_empty()),
            R::EmptyToolName,
        )?;
        let names: Vec<&str> = self.tools.iter().map(|t| t.name.as_str()).collect();
        check(!has_duplicates(&names), R::DuplicateToolNames)?;
        self.matchers.iter().try_for_each(validate_matcher)?;
        check(
            self.script_ref_fields.iter().all(|s| is_valid_selector(s)),
            R::BadScriptRefSelector,
        )?;
        check(!self.evidence.is_empty(), R::NoEvidence)?;
        check(self.evidence.iter().all(is_valid_evidence), R::BadEvidence)?;
        if let Some(builtin) = &self.builtin {
            check(!builtin.is_empty(), R::EmptyBuiltin)?;
            let has_notes = self
                .detection_notes
                .as_deref()
                .is_some_and(|n| !n.trim().is_empty());
            check(has_notes, R::BuiltinWithoutNotes)?;
        }
        self.validate_status()
    }

    // Lifecycle fields are only allowed with their status so no entry carries
    // contradictory metadata (an active entry with an `until` version).
    fn validate_status(&self) -> Result<(), R> {
        match self.status {
            Status::Active => check(
                self.until.is_none() && self.superseded_by.is_none(),
                R::ActiveWithLifecycle,
            ),
            Status::Historical => {
                check(self.until.is_some(), R::HistoricalWithoutUntil)?;
                check(self.superseded_by.is_none(), R::HistoricalWithSupersededBy)
            }
            Status::Deprecated => {
                let target = self.superseded_by.as_deref().unwrap_or_default();
                check(
                    is_valid_id(target) && target != self.id,
                    R::DeprecatedWithoutTarget,
                )
            }
        }
    }
}

/// Deserializes TOML, prefixing parser messages with the 1-based line.
pub(crate) fn parse_toml<T: DeserializeOwned>(text: &str) -> Result<T, DbError> {
    toml::from_str(text).map_err(|e| {
        // `message()` drops the location, so prefix the 1-based line.
        let line = e.span().map(|s| 1 + text[..s.start].matches('\n').count());
        DbError::Parse {
            message: match line {
                Some(n) => format!("line {n}: {}", e.message()),
                None => e.message().to_owned(),
            },
        }
    })
}

pub(crate) fn check(ok: bool, reason: R) -> Result<(), R> {
    if ok { Ok(()) } else { Err(reason) }
}

// One reason per failure so an entry author knows which matcher rule broke.
fn validate_matcher(matcher: &Matcher) -> Result<(), R> {
    match matcher {
        Matcher::FilePresence {} => Ok(()),
        Matcher::KeyExists { selector } => check(is_valid_selector(selector), R::EmptySelector),
        Matcher::KeyEquals {
            selector, values, ..
        } => {
            check(is_valid_selector(selector), R::EmptySelector)?;
            check(!values.is_empty(), R::EmptyValues)?;
            // Larger integers lose precision in JSON consumers (I-JSON, RFC 7493).
            let safe = |l: &Literal| !matches!(l, Literal::Int(n) if n.unsigned_abs() > MAX_SAFE_INT.unsigned_abs());
            check(values.iter().all(safe), R::UnsafeInteger)
        }
        Matcher::KeyNameMatches { selector, names } => {
            check(is_valid_selector(selector), R::EmptySelector)?;
            check(
                !names.is_empty() && names.iter().all(|n| !n.is_empty()),
                R::EmptyNames,
            )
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
    use crate::error::{DbError, InvalidReason as R};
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

    fn invalid_reason(text: &str) -> R {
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
                ignore_ascii_case: false,
            }]
        );

        let ci = Entry::from_toml(&VALID.replace(
            "values = [\"folderOpen\"]",
            "values = [\"folderOpen\"]\nignore_ascii_case = true",
        ))
        .expect("valid case-insensitive entry");
        assert_eq!(
            ci.matchers,
            vec![Matcher::KeyEquals {
                selector: vec![
                    "tasks".into(),
                    "[]".into(),
                    "runOptions".into(),
                    "runOn".into()
                ],
                values: vec![Literal::Str("folderOpen".into())],
                ignore_ascii_case: true,
            }]
        );
        assert!(
            ci.to_canonical_json()
                .to_canonical()
                .contains("\"ignore_ascii_case\":true")
        );
        assert!(
            !entry
                .to_canonical_json()
                .to_canonical()
                .contains("ignore_ascii_case")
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
        assert_eq!(invalid_reason(&big), R::UnsafeInteger);

        let historical = VALID.replace("status = \"active\"", "status = \"historical\"");
        assert_eq!(invalid_reason(&historical), R::HistoricalWithoutUntil);

        let deprecated = VALID.replace("status = \"active\"", "status = \"deprecated\"");
        assert_eq!(invalid_reason(&deprecated), R::DeprecatedWithoutTarget);

        let http = VALID.replace("https://code", "http://code");
        assert_eq!(invalid_reason(&http), R::BadEvidence);

        let builtin = VALID.replace("paths = [", "builtin = \"x\"\npaths = [");
        assert_eq!(invalid_reason(&builtin), R::BuiltinWithoutNotes);

        let dup_paths = VALID.replace(
            "paths = [\".vscode/tasks.json\"]",
            "paths = [\".vscode/tasks.json\", \".vscode/tasks.json\"]",
        );
        assert_eq!(invalid_reason(&dup_paths), R::DuplicatePaths);

        // E1: a right-to-left override could reorder what a reviewer reads.
        let bidi = VALID.replace("title = \"VS Code", "title = \"\u{202e}VS Code");
        assert_eq!(invalid_reason(&bidi), R::HiddenCharacter);
    }

    #[test]
    fn reports_the_specific_matcher_rule() {
        let selector = VALID.replace(
            "selector = [\"tasks\", \"[]\", \"runOptions\", \"runOn\"]",
            "selector = [\"tasks\", \"\"]",
        );
        assert_eq!(invalid_reason(&selector), R::EmptySelector);

        let values = VALID.replace("values = [\"folderOpen\"]", "values = []");
        assert_eq!(invalid_reason(&values), R::EmptyValues);

        let names = VALID
            .replace("kind = \"key_equals\"", "kind = \"key_name_matches\"")
            .replace("values = [\"folderOpen\"]", "names = [\"\"]");
        assert_eq!(invalid_reason(&names), R::EmptyNames);
    }
}
