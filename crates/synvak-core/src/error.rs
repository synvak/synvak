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
            Self::IoFailure => "fatal I/O failure",
        };
        f.write_str(msg)
    }
}

impl Error for EngineError {}

#[cfg(test)]
mod tests {
    use super::EngineError;

    #[test]
    fn display_messages_are_stable_and_non_empty() {
        let variants = [
            EngineError::InvalidRepoPath,
            EngineError::InvalidSignalId,
            EngineError::Sha256RepoUnsupported,
            EngineError::MaxNestingDepthExceeded,
            EngineError::MaxSymlinkHopsExceeded,
            EngineError::InvalidGitObject,
            EngineError::IoFailure,
        ];
        for err in variants {
            assert!(!err.to_string().is_empty());
        }
    }
}
