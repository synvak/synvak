//! Typed command-line errors; every one maps to exit code 2 (ADR-0009 §4).

use std::fmt;

use synvak_core::EscapedText;

/// Why the command line was rejected; always exit code 2 (ADR-0009 §4).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum UsageError {
    /// No command was given.
    MissingCommand,
    /// The first argument is not a known command.
    UnknownCommand(EscapedText),
    /// An option is not recognized.
    UnknownOption(EscapedText),
    /// An option was given without its value.
    MissingValue(&'static str),
    /// An option value is not one of the accepted values.
    InvalidValue(&'static str, EscapedText),
    /// The same option was given twice.
    DuplicateOption(&'static str),
    /// A required operand is missing.
    MissingOperand(&'static str),
    /// More operands than the command accepts.
    UnexpectedOperand(EscapedText),
    /// An argument other than `--repo` or `--config` values is not valid UTF-8.
    NonUtf8Argument,
}

impl fmt::Display for UsageError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::MissingCommand => f.write_str("missing command"),
            Self::UnknownCommand(c) => write!(f, "unknown command '{c}'"),
            Self::UnknownOption(o) => write!(f, "unknown option '{o}'"),
            Self::MissingValue(o) => write!(f, "option '{o}' requires a value"),
            Self::InvalidValue(o, v) => write!(f, "invalid value '{v}' for option '{o}'"),
            Self::DuplicateOption(o) => write!(f, "option '{o}' given more than once"),
            Self::MissingOperand(name) => write!(f, "missing required argument <{name}>"),
            Self::UnexpectedOperand(a) => write!(f, "unexpected argument '{a}'"),
            Self::NonUtf8Argument => f.write_str("arguments must be valid UTF-8"),
        }
    }
}

impl std::error::Error for UsageError {}

/// Echoed arguments are bounded and escaped: a pasted argument may carry
/// terminal control sequences.
pub(super) fn escape(text: &str) -> EscapedText {
    EscapedText::from_untrusted_bounded(text.as_bytes(), 64)
}
