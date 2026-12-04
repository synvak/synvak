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
        /// Static description of the violated rule.
        reason: &'static str,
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
