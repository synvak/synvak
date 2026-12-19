//! Structured, OS-independent validation errors for `synvak.toml` (ADR-0009).

use std::error::Error;
use std::fmt;

/// Deterministic validation error for `synvak.toml` (maps to exit 2).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum ConfigError {
    /// File exceeded [`crate::config::MAX_CONFIG_FILE_BYTES`].
    TooLarge,
    /// File was not valid UTF-8.
    InvalidUtf8,
    /// File contained forbidden control, bidi, or invisible characters.
    HiddenChars,
    /// File contained `{`; inline tables are not part of the schema.
    InlineTable,
    /// TOML syntax error, wrong field type, or unknown field (`deny_unknown_fields`).
    Syntax,
    /// `fail_on` was not one of `none|info|low|medium|high|critical`.
    InvalidFailOn,
    /// Number of `[[ignore]]` rules exceeded [`crate::config::MAX_IGNORE_RULES`].
    TooManyRules,
    /// An `[[ignore]]` rule specified neither `signal_id` nor `db_entry_id`.
    EmptyRule,
    /// An `[[ignore]]` rule with only a `signal_id` had no `paths`, which would
    /// silence that signal in the whole repository.
    MissingPaths,
    /// An `[[ignore]]` rule specified an invalid or wildcard `signal_id`.
    InvalidSignalId,
    /// An `[[ignore]]` rule attempted to suppress a protected `SVK9xxx` signal.
    ProtectedSignal,
    /// An `[[ignore]]` rule specified a malformed `db_entry_id`.
    InvalidDbEntryId,
    /// Number of `paths` globs in a rule exceeded [`crate::config::MAX_PATHS_PER_RULE`].
    TooManyPaths,
    /// A `paths` glob was empty, too long, or violated the closed glob grammar.
    InvalidPathGlob,
    /// An `[[ignore]]` rule omitted `reason` or provided only whitespace.
    EmptyReason,
    /// An `[[ignore]]` `reason` exceeded [`crate::config::MAX_REASON_CHARS`].
    ReasonTooLong,
    /// `synvak.toml` in a git tree was not a plain regular file (e.g. symlink, gitlink, or directory).
    NotRegularFile,
    /// `synvak.toml` in a git tree had non-canonical ASCII casing or collided with another variant.
    CaseCollision,
    /// `synvak.toml` in a git tree was skipped during the tree walk and could not be read.
    UnreadableEntry,
    /// An `[[ignore]]` rule specified an invalid `expires` date (must be `YYYY-MM-DD`).
    InvalidExpiry,
}

impl fmt::Display for ConfigError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let msg = match self {
            Self::TooLarge => "synvak.toml exceeds 64 KiB size limit",
            Self::InvalidUtf8 => "synvak.toml is not valid UTF-8",
            Self::HiddenChars => "synvak.toml contains forbidden control or invisible characters",
            Self::InlineTable => {
                "synvak.toml must not contain '{'; write rules as [[ignore]] tables"
            }
            Self::Syntax => "synvak.toml syntax or schema error",
            Self::InvalidFailOn => {
                "synvak.toml fail_on must be none, info, low, medium, high, or critical"
            }
            Self::TooManyRules => "synvak.toml exceeds maximum ignore rules",
            Self::EmptyRule => "synvak.toml ignore rule must specify signal_id or db_entry_id",
            Self::MissingPaths => "synvak.toml ignore rule with only signal_id requires paths",
            Self::InvalidSignalId => "synvak.toml ignore rule has invalid signal_id",
            Self::ProtectedSignal => {
                "synvak.toml cannot suppress SVK9xxx fail-closed or policy signals"
            }
            Self::InvalidDbEntryId => "synvak.toml ignore rule has invalid db_entry_id",
            Self::TooManyPaths => "synvak.toml ignore rule exceeds maximum paths",
            Self::InvalidPathGlob => "synvak.toml ignore rule has invalid path glob",
            Self::EmptyReason => "synvak.toml ignore rule requires a non-empty reason",
            Self::ReasonTooLong => "synvak.toml ignore rule reason exceeds maximum length",
            Self::NotRegularFile => "synvak.toml must be a regular file",
            Self::CaseCollision => "synvak.toml has non-canonical casing or a case collision",
            Self::UnreadableEntry => "synvak.toml tree entry could not be analyzed",
            Self::InvalidExpiry => {
                "synvak.toml ignore rule has invalid expires date (expected YYYY-MM-DD)"
            }
        };
        f.write_str(msg)
    }
}

impl Error for ConfigError {}
