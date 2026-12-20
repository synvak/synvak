//! Hardened `synvak.toml` configuration shield type (`BaseConfig`, ADR-0006, ADR-0007 §3).
//!
//! A `BaseConfig` is trusted policy: callers must build it only from defaults,
//! the `base` git tree in `diff` mode, or an explicit CLI `--config` file. The
//! parser sees plain bytes and cannot tell where they came from, so never pass
//! it bytes from a PR `head` tree or from an audited repository.

mod date;
mod error;
mod parse;
mod tamper;

use std::collections::BTreeSet;

pub use self::date::MAX_EXPIRY_DAYS;
pub use self::error::ConfigError;
pub use self::tamper::config_tamper_findings;

use self::date::{ExpiryDate, ExpiryStatus, config_expiry_findings};

use crate::analyzers::glob::matches_glob;
use crate::analyzers::snapshot::TreeSnapshot;
use crate::error::EngineError;
use crate::finding::{Finding, Severity, SignalId};
use crate::git::{Blob, TreeStore};

use self::parse::parse_config;
use self::tamper::{first_segment, is_config_path, is_config_raw_path, is_plain_policy_file};

/// Canonical root-level policy filename inside a repository.
pub const CONFIG_FILENAME: &str = "synvak.toml";

/// Maximum byte size of `synvak.toml` before rejecting fail-closed (64 KiB).
pub const MAX_CONFIG_FILE_BYTES: u64 = 64 * 1024;

/// Maximum number of `[[ignore]]` rules permitted in a single `synvak.toml`.
pub const MAX_IGNORE_RULES: usize = 256;

/// Maximum number of path globs permitted inside a single `[[ignore]]` rule.
pub const MAX_PATHS_PER_RULE: usize = 64;

/// Maximum byte length of a single path glob inside `[[ignore]]`.
pub const MAX_GLOB_LEN: usize = 512;

/// Maximum Unicode scalar count of a single `[[ignore]]` `reason`.
pub const MAX_REASON_CHARS: usize = 512;

/// Where the active [`BaseConfig`] originated; never contains host paths (ADR-0006).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum ConfigSource {
    /// Built-in default policy (no `synvak.toml` loaded).
    #[default]
    Default,
    /// Loaded from `synvak.toml` in the `base` tree of a `diff`.
    Base,
    /// Loaded from an explicit `--config` path passed on the CLI.
    Cli,
}

impl ConfigSource {
    /// Returns the deterministic lowercase source string reported in `ScopeHeader`.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Default => "default",
            Self::Base => "base",
            Self::Cli => "cli",
        }
    }
}

/// Returns `true` for permanent `SVK9xxx` engine/policy/fail-closed signals,
/// which may never be suppressed by `synvak.toml`.
#[must_use]
pub fn is_protected_signal(id: &SignalId) -> bool {
    id.as_str().starts_with("SVK9")
}

/// One validated `[[ignore]]` suppression rule from `synvak.toml`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct IgnoreRule {
    pub(crate) signal_id: Option<SignalId>,
    pub(crate) db_entry_id: Option<String>,
    pub(crate) paths: Vec<String>,
    pub(crate) expires: Option<ExpiryDate>,
    pub(crate) reason: String,
}

impl IgnoreRule {
    /// Optional `SVKdddd` signal constraint.
    #[must_use]
    pub const fn signal_id(&self) -> Option<SignalId> {
        self.signal_id
    }

    /// Optional `synvak-db` entry constraint.
    #[must_use]
    pub fn db_entry_id(&self) -> Option<&str> {
        self.db_entry_id.as_deref()
    }

    /// Optional closed-grammar path globs (matched case-sensitively).
    #[must_use]
    pub fn paths(&self) -> &[String] {
        &self.paths
    }

    /// Optional inclusive UTC expiry date (`YYYY-MM-DD`).
    #[must_use]
    pub fn expires(&self) -> Option<&str> {
        self.expires.as_ref().map(ExpiryDate::as_str)
    }

    /// Mandatory human justification recorded with the rule.
    #[must_use]
    pub fn reason(&self) -> &str {
        &self.reason
    }

    pub(crate) fn expiry_status(&self, ref_time: Option<i64>) -> ExpiryStatus {
        self.expires
            .as_ref()
            .map_or(ExpiryStatus::Active, |date| date.evaluate(ref_time))
    }

    /// Returns `true` if `finding` matches this rule, is not protected, and
    /// has no `expires` constraint (fail-closed without `ref_time`).
    #[must_use]
    pub fn matches(&self, finding: &Finding) -> bool {
        self.matches_at(finding, None)
    }

    /// Returns `true` if `finding` matches this rule at UTC `ref_time`
    /// (Unix epoch seconds) and is not a protected `SVK9xxx` signal.
    #[must_use]
    pub fn matches_at(&self, finding: &Finding, ref_time: Option<i64>) -> bool {
        if is_protected_signal(&finding.signal_id) {
            return false;
        }
        if self.expiry_status(ref_time) != ExpiryStatus::Active {
            return false;
        }
        if let Some(sig) = self.signal_id
            && finding.signal_id != sig
        {
            return false;
        }
        if let Some(entry_id) = &self.db_entry_id
            && finding.db_entry_id.as_deref() != Some(entry_id.as_str())
        {
            return false;
        }
        self.paths.is_empty()
            || self
                .paths
                .iter()
                .any(|glob| matches_glob(glob, &finding.path, true))
    }
}

/// Validated, trusted policy configuration (ADR-0006 §2.4, ADR-0007 §3).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct BaseConfig {
    source: ConfigSource,
    fail_on: Option<Severity>,
    ignores: Vec<IgnoreRule>,
}

impl BaseConfig {
    /// Parses and validates `synvak.toml` bytes read from the `base` git tree.
    ///
    /// # Errors
    ///
    /// Returns [`ConfigError`] if the bytes exceed size limits, fail UTF-8 or
    /// TOML parsing, contain hidden characters, or violate policy constraints.
    ///
    /// # Examples
    ///
    /// ```
    /// use synvak_core::{BaseConfig, ConfigSource, Severity};
    ///
    /// # fn main() -> Result<(), synvak_core::ConfigError> {
    /// let cfg = BaseConfig::parse_from_base(b"fail_on = \"high\"\n")?;
    /// assert_eq!(cfg.source(), ConfigSource::Base);
    /// assert_eq!(cfg.fail_on(), Some(Severity::High));
    /// # Ok(())
    /// # }
    /// ```
    pub fn parse_from_base(bytes: &[u8]) -> Result<Self, ConfigError> {
        let (fail_on, ignores) = parse_config(bytes)?;
        Ok(Self {
            source: ConfigSource::Base,
            fail_on,
            ignores,
        })
    }

    /// Parses and validates `synvak.toml` bytes read from an explicit `--config` CLI file.
    ///
    /// # Errors
    ///
    /// Returns [`ConfigError`] for the same validation failures as [`Self::parse_from_base`].
    pub fn parse_from_cli(bytes: &[u8]) -> Result<Self, ConfigError> {
        let (fail_on, ignores) = parse_config(bytes)?;
        Ok(Self {
            source: ConfigSource::Cli,
            fail_on,
            ignores,
        })
    }

    /// Loads `synvak.toml` strictly from a `base` [`TreeSnapshot`], failing
    /// closed on non-file entries, ASCII case collisions, skipped paths, or
    /// invalid TOML.
    ///
    /// # Errors
    ///
    /// Returns [`EngineError::InvalidConfig`] if `synvak.toml` is invalid,
    /// oversized, a non-file entry, skipped during the walk, or collides in
    /// ASCII case; propagates store I/O errors directly.
    pub fn load_from_base_tree<S: TreeStore>(
        store: &S,
        base: &TreeSnapshot<S::Id>,
    ) -> Result<Self, EngineError> {
        if base
            .walk
            .skipped
            .iter()
            .any(|s| is_config_raw_path(&s.path))
        {
            return Err(EngineError::InvalidConfig(ConfigError::UnreadableEntry));
        }
        let matches: Vec<_> = base
            .walk
            .entries
            .iter()
            .filter(|e| is_config_path(&e.path))
            .collect();
        let entry = match matches.as_slice() {
            [] => return Ok(Self::default()),
            [only] => *only,
            many => {
                let has_case_variant = many
                    .iter()
                    .any(|e| first_segment(e.path.as_bytes()) != CONFIG_FILENAME.as_bytes());
                let err = if has_case_variant {
                    ConfigError::CaseCollision
                } else {
                    ConfigError::NotRegularFile
                };
                return Err(EngineError::InvalidConfig(err));
            }
        };
        if first_segment(entry.path.as_bytes()) != CONFIG_FILENAME.as_bytes() {
            return Err(EngineError::InvalidConfig(ConfigError::CaseCollision));
        }
        if entry.path.as_bytes() != CONFIG_FILENAME.as_bytes() || !is_plain_policy_file(entry.kind)
        {
            return Err(EngineError::InvalidConfig(ConfigError::NotRegularFile));
        }
        // Check declared size before inflating the blob to bound memory.
        if store.blob_size(&entry.id)? > MAX_CONFIG_FILE_BYTES {
            return Err(EngineError::InvalidConfig(ConfigError::TooLarge));
        }
        let Blob::Full(bytes) = store.read_blob(&entry.id, MAX_CONFIG_FILE_BYTES)? else {
            return Err(EngineError::InvalidConfig(ConfigError::TooLarge));
        };
        Self::parse_from_base(&bytes).map_err(EngineError::InvalidConfig)
    }

    /// Returns where this configuration was loaded from.
    #[must_use]
    pub const fn source(&self) -> ConfigSource {
        self.source
    }

    /// Optional `fail_on` severity threshold configured in `synvak.toml`.
    #[must_use]
    pub const fn fail_on(&self) -> Option<Severity> {
        self.fail_on
    }

    /// Validated `[[ignore]]` rules.
    #[must_use]
    pub fn ignores(&self) -> &[IgnoreRule] {
        &self.ignores
    }

    /// Returns `true` if any rule suppresses `finding` without a `ref_time`
    /// (rules with `expires` never suppress without a base commit date).
    #[must_use]
    pub fn is_suppressed(&self, finding: &Finding) -> bool {
        self.is_suppressed_at(finding, None)
    }

    /// Returns `true` if any rule suppresses `finding` at UTC `ref_time`
    /// (never `true` for `SVK9xxx`).
    #[must_use]
    pub fn is_suppressed_at(&self, finding: &Finding, ref_time: Option<i64>) -> bool {
        !is_protected_signal(&finding.signal_id)
            && self
                .ignores
                .iter()
                .any(|rule| rule.matches_at(finding, ref_time))
    }

    /// Emits deduplicated `SVK9005` (`Medium`) findings for rules whose
    /// `expires` date is expired, over-cap, or unverifiable without `ref_time`.
    #[must_use]
    pub fn expiry_findings(&self, ref_time: Option<i64>) -> BTreeSet<Finding> {
        config_expiry_findings(&self.ignores, ref_time)
    }
}
