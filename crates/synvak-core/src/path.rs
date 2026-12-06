//! [`RepoPath`]: validated raw repository-relative path bytes (ADR-0006).

use crate::error::EngineError;
use crate::escape::EscapedText;

/// Validated, POSIX-separated relative repository path stored as raw bytes.
///
/// Raw bytes preserve non-UTF-8 git tree entries and guarantee identical
/// byte-wise ordering across Linux, macOS, and Windows.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct RepoPath(Vec<u8>);

impl RepoPath {
    /// Validates and wraps a repository-relative POSIX path.
    ///
    /// # Errors
    ///
    /// Returns [`EngineError::InvalidRepoPath`] if `raw` is empty, starts or ends
    /// with `/`, contains `\` or NUL bytes, or has empty, `.`, or `..` segments.
    ///
    /// # Examples
    ///
    /// ```
    /// use synvak_core::RepoPath;
    ///
    /// # fn main() -> Result<(), synvak_core::EngineError> {
    /// let path = RepoPath::new(b".vscode/tasks.json".to_vec())?;
    /// assert_eq!(path.file_name(), b"tasks.json");
    /// # Ok(())
    /// # }
    /// ```
    pub fn new(raw: Vec<u8>) -> Result<Self, EngineError> {
        if raw.is_empty()
            || raw.starts_with(b"/")
            || raw.ends_with(b"/")
            || raw.contains(&0)
            || raw.contains(&b'\\')
        {
            return Err(EngineError::InvalidRepoPath);
        }

        for segment in raw.split(|&b| b == b'/') {
            if segment.is_empty() || segment == b"." || segment == b".." {
                return Err(EngineError::InvalidRepoPath);
            }
        }

        Ok(Self(raw))
    }

    /// Returns the raw POSIX-separated path bytes.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8] {
        &self.0
    }

    /// Returns the final path segment (file or directory name).
    #[must_use]
    pub fn file_name(&self) -> &[u8] {
        match self.0.iter().rposition(|&b| b == b'/') {
            Some(idx) => &self.0[idx + 1..],
            None => &self.0,
        }
    }

    /// Converts the untrusted path bytes into terminal- and CI-safe [`EscapedText`].
    #[must_use]
    pub fn to_escaped_text(&self) -> EscapedText {
        EscapedText::from_untrusted(&self.0)
    }
}

#[cfg(test)]
mod tests {
    use super::RepoPath;
    use crate::error::EngineError;

    #[test]
    fn accepts_valid_relative_and_non_utf8_paths() {
        let p1 = RepoPath::new(b".vscode/tasks.json".to_vec()).expect("valid path");
        assert_eq!(p1.as_bytes(), b".vscode/tasks.json");
        assert_eq!(p1.file_name(), b"tasks.json");

        let p2 = RepoPath::new(b"dir/bad\xffname".to_vec()).expect("non-utf8 is valid in git");
        assert_eq!(p2.file_name(), b"bad\xffname");
    }

    #[test]
    fn rejects_invalid_paths() {
        let invalid: &[&[u8]] = &[
            b"",
            b"/",
            b"/etc/passwd",
            b"dir/",
            b"dir//file",
            b"dir\\file",
            b".",
            b"..",
            b"a/./b",
            b"a/../b",
            b"a\0b",
        ];

        for raw in invalid {
            assert_eq!(
                RepoPath::new(raw.to_vec()),
                Err(EngineError::InvalidRepoPath),
                "expected InvalidRepoPath for {raw:?}"
            );
        }
    }

    #[test]
    fn orders_deterministically_by_raw_bytes() {
        let a = RepoPath::new(b"a/b".to_vec()).expect("valid");
        let b = RepoPath::new(b"a/c".to_vec()).expect("valid");
        let c = RepoPath::new(b"b/a".to_vec()).expect("valid");
        assert!(a < b && b < c);
    }
}
