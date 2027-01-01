//! Runs a parsed [`Invocation`]: open the repository, resolve revisions, run
//! the engine, render, and pick the exit code (ADR-0009 §4).
//!
//! Nothing here writes to `stdout` or `stderr`; `main.rs` does, so the whole
//! decision path is testable and `stdout` only ever receives the document.

use std::fmt;
use std::path::Path;

use synvak_core::explain::explain;
use synvak_core::git::GixTreeStore;
use synvak_core::output::{
    TextOptions, render_explain_json, render_explain_text, render_json, render_text,
};
use synvak_core::{BaseConfig, Db, EngineError, Report, Severity, TreeRef};

use crate::args::{ColorChoice, Command, Format, Invocation};
use crate::config_file::load_cli_config;
use crate::repository::find_root;

/// The outcome of a successful run.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Outcome {
    /// The complete document for `stdout`.
    pub document: String,
    /// `0`, or `1` if a finding met `--fail-on`.
    pub exit_code: u8,
}

/// Why a run could not produce a report.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Failure {
    /// The repository or a revision could not be used.
    Engine(EngineError),
    /// The embedded database failed to load; CI makes this unreachable in releases.
    Database,
    /// The explicit `--config` path does not exist.
    ConfigNotFound,
    /// `explain` was given an id that is neither a signal nor a db entry.
    UnknownExplainId,
    /// The target path is inside no git repository.
    NotAGitRepository,
}

impl Failure {
    /// Exit code: `2` for problems with the user's repository or revisions,
    /// `3` for fatal I/O, corruption, and limit failures (ADR-0009 §4).
    #[must_use]
    pub const fn exit_code(self) -> u8 {
        match self {
            Self::Engine(
                EngineError::UnknownRevision
                | EngineError::MissingGitObject
                | EngineError::Sha256RepoUnsupported
                | EngineError::GitAlternatesUnsupported
                | EngineError::InvalidConfig(_),
            )
            | Self::ConfigNotFound
            | Self::UnknownExplainId
            | Self::NotAGitRepository => 2,
            Self::Engine(_) | Self::Database => 3,
        }
    }
}

impl fmt::Display for Failure {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Engine(err) => err.fmt(f),
            Self::Database => f.write_str("embedded database is invalid"),
            Self::ConfigNotFound => f.write_str("config file not found"),
            Self::UnknownExplainId => f.write_str("unknown signal or db entry id"),
            Self::NotAGitRepository => f.write_str("not a git repository"),
        }
    }
}

impl std::error::Error for Failure {}

/// Host facts the color decision depends on, gathered by `main.rs`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Host {
    /// `stdout` is a terminal.
    pub stdout_is_terminal: bool,
    /// `NO_COLOR` is set to a non-empty value (<https://no-color.org>).
    pub no_color: bool,
}

/// Runs any invocation; `help` and `version` succeed without a repository.
///
/// # Errors
///
/// Returns a [`Failure`] if the repository cannot be opened, a revision does
/// not resolve, analysis fails, or the embedded database is invalid.
///
/// # Examples
///
/// ```no_run
/// use synvak_cli::args::parse;
/// use synvak_cli::run::{Host, execute};
///
/// # fn main() -> Result<(), Box<dyn std::error::Error>> {
/// let invocation = parse(["audit", "--format=json"].map(Into::into))?;
/// let outcome = execute(&invocation, Host::default())?;
/// print!("{}", outcome.document);
/// # Ok(())
/// # }
/// ```
pub fn execute(invocation: &Invocation, host: Host) -> Result<Outcome, Failure> {
    let (base, head) = match &invocation.command {
        Command::Help => return Ok(success(crate::USAGE.to_owned())),
        Command::Version => {
            return Ok(success(format!("synvak {}\n", synvak_core::ENGINE_VERSION)));
        }
        Command::Explain { id } => return explain_outcome(id, invocation.format),
        Command::Audit { rev } => (None, rev.as_str()),
        Command::Diff { base, head } => (Some(base.as_str()), head.as_str()),
    };
    let cli_config = invocation
        .config
        .as_deref()
        .map(load_cli_config)
        .transpose()?;
    let db = Db::embedded().map_err(|_| Failure::Database)?;
    let report = analyze(&invocation.repo, base, head, cli_config.as_ref(), db)?;
    let document = match invocation.format {
        Format::Json => render_json(&report),
        Format::Text => render_text(
            &report,
            TextOptions {
                color: use_color(invocation.color, host),
            },
            db,
        ),
    };
    let threshold = effective_fail_on(invocation.fail_on, report.policy_fail_on);
    Ok(Outcome {
        document,
        exit_code: u8::from(fails(&report, threshold)),
    })
}

fn explain_outcome(id: &str, format: Format) -> Result<Outcome, Failure> {
    let db = Db::embedded().map_err(|_| Failure::Database)?;
    let found = explain(db, id).ok_or(Failure::UnknownExplainId)?;
    Ok(success(match format {
        Format::Text => render_explain_text(&found),
        Format::Json => render_explain_json(&found),
    }))
}

const fn success(document: String) -> Outcome {
    Outcome {
        document,
        exit_code: 0,
    }
}

fn analyze(
    repo: &Path,
    base: Option<&str>,
    head: &str,
    cli_config: Option<&BaseConfig>,
    db: &Db,
) -> Result<Report, Failure> {
    let root = find_root(repo)?;
    let store = GixTreeStore::open(&root).map_err(Failure::Engine)?;
    // A revision is reported by the object id it names and analyzed by its tree.
    let resolve = |rev: &str| -> Result<_, EngineError> {
        let id = store.resolve_rev(rev)?;
        let (tree, time) = store.resolve_tree_and_time(&id)?;
        Ok((id.to_string(), tree, time))
    };
    let base = base.map(resolve).transpose().map_err(Failure::Engine)?;
    let (head_oid, head_tree, _) = resolve(head).map_err(Failure::Engine)?;
    let head = TreeRef {
        id: &head_tree,
        oid: head_oid,
    };
    let ref_time = base.as_ref().and_then(|(_, _, time)| *time);
    let base = base.as_ref().map(|(oid, tree, _)| TreeRef {
        id: tree,
        oid: oid.clone(),
    });
    synvak_core::diff_with_policy(&store, base, head, db, cli_config, ref_time)
        .map_err(Failure::Engine)
}

/// `--color=auto` colors only a terminal, and `NO_COLOR` vetoes only `auto`:
/// an explicit `--color=always` is the user's later, more specific choice.
#[must_use]
pub const fn use_color(choice: ColorChoice, host: Host) -> bool {
    match choice {
        ColorChoice::Never => false,
        ColorChoice::Always => true,
        ColorChoice::Auto => host.stdout_is_terminal && !host.no_color,
    }
}

/// Resolves the active `--fail-on` threshold: an explicit CLI `--fail-on`
/// (including `--fail-on=none`) overrides policy `fail_on`.
#[must_use]
pub const fn effective_fail_on(
    cli: Option<Option<Severity>>,
    policy: Option<Severity>,
) -> Option<Severity> {
    match cli {
        Some(explicit) => explicit,
        None => policy,
    }
}

/// Whether any finding meets the `--fail-on` threshold.
#[must_use]
pub fn fails(report: &Report, fail_on: Option<Severity>) -> bool {
    fail_on.is_some_and(|threshold| report.findings.iter().any(|f| f.severity >= threshold))
}

#[cfg(test)]
mod tests {
    use super::{Failure, Host, effective_fail_on, use_color};
    use crate::args::ColorChoice;
    use synvak_core::{ConfigError, EngineError, Severity};

    #[test]
    fn color_policy() {
        let tty = Host {
            stdout_is_terminal: true,
            no_color: false,
        };
        let tty_no_color = Host {
            no_color: true,
            ..tty
        };
        assert!(use_color(ColorChoice::Auto, tty));
        assert!(!use_color(ColorChoice::Auto, tty_no_color));
        assert!(!use_color(ColorChoice::Auto, Host::default()));
        assert!(use_color(ColorChoice::Always, tty_no_color));
        assert!(!use_color(ColorChoice::Never, tty));
    }

    #[test]
    fn failure_exit_codes() {
        assert_eq!(Failure::Engine(EngineError::UnknownRevision).exit_code(), 2);
        assert_eq!(
            Failure::Engine(EngineError::Sha256RepoUnsupported).exit_code(),
            2
        );
        assert_eq!(Failure::Engine(EngineError::IoFailure).exit_code(), 3);
        assert_eq!(
            Failure::Engine(EngineError::InvalidGitObject).exit_code(),
            3
        );
        assert_eq!(Failure::Database.exit_code(), 3);
        assert_eq!(Failure::UnknownExplainId.exit_code(), 2);
        assert_eq!(Failure::ConfigNotFound.exit_code(), 2);
        assert_eq!(Failure::ConfigNotFound.to_string(), "config file not found");
        assert_eq!(Failure::NotAGitRepository.exit_code(), 2);
        assert_eq!(
            Failure::NotAGitRepository.to_string(),
            "not a git repository"
        );
        assert_eq!(
            Failure::Engine(EngineError::InvalidConfig(ConfigError::Syntax)).exit_code(),
            2
        );
    }

    #[test]
    fn effective_fail_on_precedence() {
        assert_eq!(effective_fail_on(None, None), None);
        assert_eq!(
            effective_fail_on(None, Some(Severity::High)),
            Some(Severity::High)
        );
        assert_eq!(effective_fail_on(Some(None), Some(Severity::High)), None);
        assert_eq!(effective_fail_on(Some(None), None), None);
        assert_eq!(
            effective_fail_on(Some(Some(Severity::Low)), Some(Severity::High)),
            Some(Severity::Low)
        );
        assert_eq!(
            effective_fail_on(Some(Some(Severity::Critical)), None),
            Some(Severity::Critical)
        );
    }
}
