#![forbid(unsafe_code)]

//! Pure deterministic analysis engine for `synvak`.

pub mod analyzers;
pub mod config;
pub mod engine;
pub mod error;
pub mod escape;
pub mod explain;
pub mod finding;
pub mod git;
pub mod output;
pub mod parsers;
pub mod path;

pub use config::{BaseConfig, ConfigError, ConfigSource, IgnoreRule};
pub use engine::{
    AnalysisMode, Report, ReportWarning, ScopeHeader, TreeRef, audit, audit_with_config, diff,
    diff_with_config, diff_with_policy,
};
pub use error::EngineError;
pub use escape::EscapedText;
pub use finding::{Finding, Severity, SignalId};
pub use path::RepoPath;
pub use synvak_db::{Db, SCHEMA_VERSION};

/// Placeholder engine version matching the workspace package version.
pub const ENGINE_VERSION: &str = env!("CARGO_PKG_VERSION");

#[cfg(test)]
mod tests {
    use super::{ENGINE_VERSION, SCHEMA_VERSION};

    #[test]
    fn core_links_db_and_version() {
        assert_eq!(SCHEMA_VERSION, "1.0");
        assert!(!ENGINE_VERSION.is_empty());
    }
}
