//! Typed errors for loading and validating `synvak-db` entries.

use std::error::Error;
use std::fmt;

/// Errors raised while loading or validating database entries.
///
/// These surface in `db-validate` and build failures, never inside findings,
/// so carrying the TOML parser message is acceptable here.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum DbError {
    /// The entry file is not valid TOML or does not match the schema types.
    Parse {
        /// Parser message, prefixed with the 1-based line when known.
        message: String,
    },
    /// The entry parsed but violates an ADR-0005 rule.
    Invalid {
        /// Entry id as written in the file (may itself be the invalid part).
        id: String,
        /// The violated rule.
        reason: InvalidReason,
    },
}

impl fmt::Display for DbError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Parse { message } => write!(f, "invalid entry file: {message}"),
            Self::Invalid { id, reason } => write!(f, "invalid entry {id:?}: {reason}"),
        }
    }
}

impl Error for DbError {}

/// ADR-0005 rule violated by an entry that parsed successfully.
///
/// A closed enum instead of free text so tests and tooling match on the rule,
/// not on wording that may be improved later.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum InvalidReason {
    /// `id` is not `<category>.<tool>.<mechanism>`.
    BadId,
    /// `title` is empty or whitespace.
    EmptyTitle,
    /// `description` is empty or whitespace.
    EmptyDescription,
    /// `platforms` is empty.
    EmptyPlatforms,
    /// `platforms` lists the same platform twice.
    DuplicatePlatforms,
    /// `paths` is empty.
    EmptyPaths,
    /// `paths` lists the same glob twice.
    DuplicatePaths,
    /// A path is outside the closed glob grammar.
    BadGlob,
    /// `tools` is empty.
    EmptyTools,
    /// A tool has an empty `name`.
    EmptyToolName,
    /// Two tools share a `name`.
    DuplicateToolNames,
    /// A matcher selector is empty or has an empty segment.
    EmptySelector,
    /// A `key_equals` matcher has no values.
    EmptyValues,
    /// A `key_name_matches` matcher has no names or an empty name.
    EmptyNames,
    /// A `script_ref_fields` selector is empty or has an empty segment.
    BadScriptRefSelector,
    /// `evidence` is empty.
    NoEvidence,
    /// Evidence has a non-`https://` URL or a malformed `checked_at`.
    BadEvidence,
    /// `builtin` is set but empty.
    EmptyBuiltin,
    /// `builtin` is set without non-empty `detection_notes`.
    BuiltinWithoutNotes,
    /// An `active` entry sets `until` or `superseded_by`.
    ActiveWithLifecycle,
    /// A `historical` entry has no `until`.
    HistoricalWithoutUntil,
    /// A `historical` entry sets `superseded_by`.
    HistoricalWithSupersededBy,
    /// A `deprecated` entry has no valid `superseded_by` other than itself.
    DeprecatedWithoutTarget,
    /// A `key_equals` integer is outside ±(2^53 − 1).
    UnsafeInteger,
    /// The file is not at `db/entries/<category>/<id>.toml`.
    MisplacedFile,
    /// Two files declare the same `id`.
    DuplicateId,
    /// `superseded_by` names an entry that does not exist.
    DanglingSupersededBy,
    /// A control, bidi, or invisible character other than LF or TAB (E1).
    HiddenCharacter,
    /// A fixture has no `expect = "match"` case.
    FixtureNoPositive,
    /// A fixture has no `expect = "no_match"` case.
    FixtureNoNegative,
    /// A fixture case name is not `[a-z0-9-]+`.
    FixtureBadCaseName,
    /// Two fixture cases share a name.
    FixtureDuplicateCase,
    /// A fixture file needs exactly one of `path`/`path_base64` and a safe relative path.
    FixtureBadPath,
    /// Two files in one fixture case share a path.
    FixtureDuplicatePath,
    /// A fixture path is both a file and a parent directory of another file.
    FixturePathConflict,
    /// A fixture file needs exactly one content source; symlinks take no `mode`
    /// and need a non-empty `symlink_target`.
    FixtureBadSource,
    /// A `match` case has no files (an empty tree can never match an entry).
    FixtureEmptyMatch,
    /// `path_base64` or `content_base64` is not strict RFC 4648 base64.
    FixtureBadBase64,
    /// `content_file` is not `[a-z0-9-]+.txt|.bin` or the file is missing.
    FixtureBadContentFile,
    /// A fixture case must define either `files` or both `base` and `head`.
    FixtureBadTrees,
}

impl InvalidReason {
    /// Human-readable description of the rule.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::BadId => "id must match <category>.<tool>.<mechanism>",
            Self::EmptyTitle => "title is empty",
            Self::EmptyDescription => "description is empty",
            Self::EmptyPlatforms => "platforms is empty",
            Self::DuplicatePlatforms => "platforms has duplicates",
            Self::EmptyPaths => "paths is empty",
            Self::DuplicatePaths => "paths has duplicates",
            Self::BadGlob => "path outside closed glob grammar",
            Self::EmptyTools => "tools is empty",
            Self::EmptyToolName => "tool name is empty",
            Self::DuplicateToolNames => "tool names must be unique",
            Self::EmptySelector => "matcher selector is empty or has an empty segment",
            Self::EmptyValues => "key_equals matcher needs at least one value",
            Self::EmptyNames => "key_name_matches matcher needs non-empty names",
            Self::BadScriptRefSelector => "invalid script_ref_fields selector",
            Self::NoEvidence => "at least one evidence entry is required",
            Self::BadEvidence => "evidence needs https:// URLs and YYYY-MM-DD checked_at",
            Self::EmptyBuiltin => "builtin is empty",
            Self::BuiltinWithoutNotes => "builtin requires detection_notes",
            Self::ActiveWithLifecycle => "active entries cannot set until or superseded_by",
            Self::HistoricalWithoutUntil => "historical entries require until",
            Self::HistoricalWithSupersededBy => "historical entries cannot set superseded_by",
            Self::DeprecatedWithoutTarget => "deprecated entries require a valid superseded_by id",
            Self::UnsafeInteger => "key_equals integer exceeds 2^53 - 1",
            Self::MisplacedFile => "file must be db/entries/<category>/<id>.toml",
            Self::DuplicateId => "duplicate id",
            Self::DanglingSupersededBy => "superseded_by points to a missing entry",
            Self::HiddenCharacter => {
                "control, bidi, or invisible character (only LF and TAB allowed)"
            }
            Self::FixtureNoPositive => "fixture needs at least one match case",
            Self::FixtureNoNegative => "fixture needs at least one no_match case",
            Self::FixtureBadCaseName => "fixture case name must be [a-z0-9-]+",
            Self::FixtureDuplicateCase => "duplicate fixture case name",
            Self::FixtureBadPath => "fixture file needs one safe relative path or path_base64",
            Self::FixtureDuplicatePath => "duplicate path in fixture case",
            Self::FixturePathConflict => "fixture path is both a file and a directory",
            Self::FixtureBadSource => {
                "fixture file needs exactly one content source; symlinks take no mode and a non-empty target"
            }
            Self::FixtureEmptyMatch => "fixture match case needs at least one file",
            Self::FixtureBadBase64 => "invalid strict base64 in fixture",
            Self::FixtureBadContentFile => "content_file must be [a-z0-9-]+.txt|.bin and exist",
            Self::FixtureBadTrees => "fixture case must specify either files or both base and head",
        }
    }
}

impl fmt::Display for InvalidReason {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}
