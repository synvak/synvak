//! Hand-rolled command-line parser (no parsing crate, ADR-0007).
//!
//! Grammar: `synvak <command> [options] [operands]`, where options may appear
//! anywhere after the command, take their value as `--opt value` or
//! `--opt=value`, and `--` ends option parsing.

use std::ffi::{OsStr, OsString};
use std::path::PathBuf;

use synvak_core::Severity;

mod error;

pub use error::UsageError;
use error::escape;

/// What the user asked `synvak` to do.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Command {
    /// Analyze every file reachable from `rev`.
    Audit {
        /// Revision to audit (default `HEAD`).
        rev: String,
    },
    /// Analyze what `head` introduces relative to `base`.
    Diff {
        /// Base revision.
        base: String,
        /// Head revision (default `HEAD`).
        head: String,
    },
    /// Describe a signal id or a `synvak-db` entry id.
    Explain {
        /// `SVKdddd` signal id or entry id.
        id: String,
    },
    /// Print usage and exit 0.
    Help,
    /// Print the version and exit 0.
    Version,
}

/// Output document format on `stdout`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Format {
    /// Human-readable text (default).
    Text,
    /// Canonical versioned JSON.
    Json,
}

/// When to color `text` output.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ColorChoice {
    /// Never emit ANSI colors.
    Never,
    /// Color only when `stdout` is a terminal and `NO_COLOR` is unset.
    Auto,
    /// Always emit ANSI colors.
    Always,
}

/// A fully parsed invocation.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Invocation {
    /// Requested command.
    pub command: Command,
    /// Output format.
    pub format: Format,
    /// Explicit `--fail-on` override from the CLI:
    /// - `None`: flag omitted (fall back to policy `fail_on`, or never fail)
    /// - `Some(None)`: explicit `--fail-on=none` (override policy to never fail)
    /// - `Some(Some(sev))`: explicit `--fail-on=<sev>` (override policy)
    pub fail_on: Option<Option<Severity>>,
    /// Color policy for `text` output.
    pub color: ColorChoice,
    /// Repository to open (default: `.`, searching parent folders for `.git`).
    pub repo: PathBuf,
    /// Optional explicit `synvak.toml` policy file passed via `--config`.
    pub config: Option<PathBuf>,
}

/// Options seen so far; `None` means "not given", so duplicates are detectable.
#[derive(Default)]
struct Seen {
    format: Option<Format>,
    fail_on: Option<Option<Severity>>,
    color: Option<ColorChoice>,
    repo: Option<PathBuf>,
    config: Option<PathBuf>,
}

/// Parses `args` (without the program name).
///
/// # Errors
///
/// Returns a [`UsageError`] describing the first problem found.
///
/// # Examples
///
/// ```
/// use synvak_cli::args::{Command, Format, parse};
///
/// # fn main() -> Result<(), synvak_cli::args::UsageError> {
/// let inv = parse(["diff", "main", "--format=json"].map(Into::into))?;
/// assert_eq!(inv.format, Format::Json);
/// assert_eq!(inv.command, Command::Diff { base: "main".into(), head: "HEAD".into() });
/// # Ok(())
/// # }
/// ```
pub fn parse<I>(args: I) -> Result<Invocation, UsageError>
where
    I: IntoIterator<Item = OsString>,
{
    let mut args = args.into_iter();
    let first = args.next().ok_or(UsageError::MissingCommand)?;
    let name = utf8(&first)?;
    let mut seen = Seen::default();
    let mut operands = Vec::new();
    match name {
        "-h" | "--help" | "help" => return Ok(finish(Command::Help, seen)),
        "-V" | "--version" | "version" => return Ok(finish(Command::Version, seen)),
        "audit" | "diff" | "explain" => {}
        other => return Err(UsageError::UnknownCommand(escape(other))),
    }
    let mut only_operands = false;
    while let Some(arg) = args.next() {
        if only_operands {
            operands.push(utf8(&arg)?.to_owned());
            continue;
        }
        if arg == "--repo" || arg.as_encoded_bytes().starts_with(b"--repo=") {
            let value = inline_or_next(&arg, &mut args, "--repo")?;
            set(&mut seen.repo, PathBuf::from(value), "--repo")?;
            continue;
        }
        if arg == "--config" || arg.as_encoded_bytes().starts_with(b"--config=") {
            let value = inline_or_next(&arg, &mut args, "--config")?;
            set(&mut seen.config, PathBuf::from(value), "--config")?;
            continue;
        }
        let text = utf8(&arg)?;
        let (flag, inline) = match text.split_once('=') {
            Some((flag, value)) if flag.starts_with("--") => (flag, Some(value)),
            _ => (text, None),
        };
        match flag {
            "--" => only_operands = true,
            "-h" | "--help" => return Ok(finish(Command::Help, seen)),
            "--format" => {
                let v = value(inline, &mut args, "--format")?;
                set(&mut seen.format, parse_format(&v)?, "--format")?;
            }
            "--fail-on" => {
                let v = value(inline, &mut args, "--fail-on")?;
                set(&mut seen.fail_on, parse_fail_on(&v)?, "--fail-on")?;
            }
            "--color" => {
                let v = value(inline, &mut args, "--color")?;
                set(&mut seen.color, parse_color(&v)?, "--color")?;
            }
            f if f.starts_with('-') && f.len() > 1 => {
                return Err(UsageError::UnknownOption(escape(f)));
            }
            _ => operands.push(text.to_owned()),
        }
    }
    let command = command(name, operands)?;
    Ok(finish(command, seen))
}

fn command(name: &str, operands: Vec<String>) -> Result<Command, UsageError> {
    let mut operands = operands.into_iter();
    let command = match name {
        "audit" => {
            let rev = operands.next().unwrap_or_else(|| "HEAD".to_owned());
            Command::Audit { rev }
        }
        "explain" => {
            let id = operands.next().ok_or(UsageError::MissingOperand("ID"))?;
            Command::Explain { id }
        }
        _ => {
            let base = operands.next().ok_or(UsageError::MissingOperand("BASE"))?;
            let head = operands.next().unwrap_or_else(|| "HEAD".to_owned());
            Command::Diff { base, head }
        }
    };
    match operands.next() {
        Some(extra) => Err(UsageError::UnexpectedOperand(escape(&extra))),
        None => Ok(command),
    }
}

fn finish(command: Command, seen: Seen) -> Invocation {
    Invocation {
        command,
        format: seen.format.unwrap_or(Format::Text),
        fail_on: seen.fail_on,
        color: seen.color.unwrap_or(ColorChoice::Auto),
        repo: seen.repo.unwrap_or_else(|| PathBuf::from(".")),
        config: seen.config,
    }
}

fn set<T>(slot: &mut Option<T>, value: T, name: &'static str) -> Result<(), UsageError> {
    if slot.replace(value).is_some() {
        return Err(UsageError::DuplicateOption(name));
    }
    Ok(())
}

fn value(
    inline: Option<&str>,
    rest: &mut impl Iterator<Item = OsString>,
    name: &'static str,
) -> Result<String, UsageError> {
    match inline {
        Some(v) => Ok(v.to_owned()),
        None => {
            let next = rest.next().ok_or(UsageError::MissingValue(name))?;
            Ok(utf8(&next)?.to_owned())
        }
    }
}

// `--repo PATH` keeps raw OS bytes, since a repository path need not be
// UTF-8. The `--repo=PATH` form must be UTF-8: splitting an `OsStr` at `=`
// has no safe stable API.
fn inline_or_next(
    arg: &OsStr,
    rest: &mut impl Iterator<Item = OsString>,
    name: &'static str,
) -> Result<OsString, UsageError> {
    if arg == name {
        let next = rest.next().ok_or(UsageError::MissingValue(name))?;
        if next.is_empty() {
            return Err(UsageError::MissingValue(name));
        }
        return Ok(next);
    }
    let text = utf8(arg)?;
    let value = text.split_once('=').map_or("", |(_, v)| v);
    if value.is_empty() {
        return Err(UsageError::MissingValue(name));
    }
    Ok(OsString::from(value))
}

fn parse_format(v: &str) -> Result<Format, UsageError> {
    match v {
        "text" => Ok(Format::Text),
        "json" => Ok(Format::Json),
        _ => Err(UsageError::InvalidValue("--format", escape(v))),
    }
}

fn parse_fail_on(v: &str) -> Result<Option<Severity>, UsageError> {
    match v {
        "none" => Ok(None),
        "info" => Ok(Some(Severity::Info)),
        "low" => Ok(Some(Severity::Low)),
        "medium" => Ok(Some(Severity::Medium)),
        "high" => Ok(Some(Severity::High)),
        "critical" => Ok(Some(Severity::Critical)),
        _ => Err(UsageError::InvalidValue("--fail-on", escape(v))),
    }
}

fn parse_color(v: &str) -> Result<ColorChoice, UsageError> {
    match v {
        "never" => Ok(ColorChoice::Never),
        "auto" => Ok(ColorChoice::Auto),
        "always" => Ok(ColorChoice::Always),
        _ => Err(UsageError::InvalidValue("--color", escape(v))),
    }
}

fn utf8(arg: &OsStr) -> Result<&str, UsageError> {
    arg.to_str().ok_or(UsageError::NonUtf8Argument)
}
