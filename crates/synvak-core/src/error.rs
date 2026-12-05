use std::error::Error;
use std::fmt;

/// Deterministic, OS-independent error variants produced by the analysis engine.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum EngineError {
    /// Repository path is empty, absolute, contains backslashes, NUL bytes, or `.`/`..` segments.
    InvalidRepoPath,
    /// Signal identifier does not match the `SVKdddd` permanent format.
    InvalidSignalId,
    /// Repository uses SHA-256 object format, which is rejected fail-closed in v0.1.
    Sha256RepoUnsupported,
    /// Tree or parser traversal exceeded the deterministic nesting limit.
    MaxNestingDepthExceeded,
    /// Symlink resolution exceeded the deterministic hop limit or formed a cycle.
    MaxSymlinkHopsExceeded,
    /// Git object could not be decoded or violated structural invariants.
    InvalidGitObject,
    /// A referenced git object does not exist in the repository.
    MissingGitObject,
    /// A tree walk read more entries than the deterministic limit allows.
    MaxTreeEntriesExceeded,
    /// Fatal I/O failure mapped without embedding host-specific error text.
    IoFailure,
}

impl fmt::Display for EngineError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let msg = match self {
            Self::InvalidRepoPath => "invalid repository path",
            Self::InvalidSignalId => "invalid signal identifier",
            Self::Sha256RepoUnsupported => "SHA-256 git repositories are not supported",
            Self::MaxNestingDepthExceeded => "maximum nesting depth exceeded",
            Self::MaxSymlinkHopsExceeded => "maximum symlink hops exceeded",
            Self::InvalidGitObject => "invalid git object",
            Self::MissingGitObject => "missing git object",
            Self::MaxTreeEntriesExceeded => "maximum tree entries exceeded",
            Self::IoFailure => "fatal I/O failure",
        };
        f.write_str(msg)
    }
}

impl Error for EngineError {}

#[cfg(test)]
mod tests {
    use super::EngineError;

    // Display strings are an output contract (ADR-0009): changing one must
    // fail this test so the change is deliberate.
    #[test]
    fn display_messages_are_stable() {
        let cases = [
            (EngineError::InvalidRepoPath, "invalid repository path"),
            (EngineError::InvalidSignalId, "invalid signal identifier"),
            (
                EngineError::Sha256RepoUnsupported,
                "SHA-256 git repositories are not supported",
            ),
            (
                EngineError::MaxNestingDepthExceeded,
                "maximum nesting depth exceeded",
            ),
            (
                EngineError::MaxSymlinkHopsExceeded,
                "maximum symlink hops exceeded",
            ),
            (EngineError::InvalidGitObject, "invalid git object"),
            (EngineError::MissingGitObject, "missing git object"),
            (
                EngineError::MaxTreeEntriesExceeded,
                "maximum tree entries exceeded",
            ),
            (EngineError::IoFailure, "fatal I/O failure"),
        ];
        for (err, expected) in cases {
            assert_eq!(err.to_string(), expected);
        }
    }
}
