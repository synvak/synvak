//! Findings, severities, and permanent signal ids (ADR-0009).

use std::fmt;

use crate::error::EngineError;
use crate::escape::EscapedText;
use crate::path::RepoPath;

/// Finding severity ordered from lowest to highest impact.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Severity {
    /// Informational finding or retired rule notice.
    Info,
    /// Low-severity signal.
    Low,
    /// Medium-severity signal.
    Medium,
    /// High-severity signal (also default for Tier 1 `UNANALYZED` files).
    High,
    /// Critical-severity signal.
    Critical,
}

impl Severity {
    /// Returns the lowercase canonical string representation.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Info => "info",
            Self::Low => "low",
            Self::Medium => "medium",
            Self::High => "high",
            Self::Critical => "critical",
        }
    }
}

impl fmt::Display for Severity {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Permanent 4-digit signal identifier (`SVK1001`–`SVK9999`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct SignalId([u8; 7]);

impl SignalId {
    /// Validates and constructs a permanent `SVKdddd` signal identifier (`SVK1001`–`SVK9999`).
    ///
    /// # Errors
    ///
    /// Returns [`EngineError::InvalidSignalId`] if `raw` does not start with
    /// `"SVK"` followed by four ASCII digits in the `1001`–`9999` range.
    ///
    /// # Examples
    ///
    /// ```
    /// use synvak_core::SignalId;
    ///
    /// # fn main() -> Result<(), synvak_core::EngineError> {
    /// let id = SignalId::new("SVK1001")?;
    /// assert_eq!(id.as_str(), "SVK1001");
    /// # Ok(())
    /// # }
    /// ```
    pub fn new(raw: &str) -> Result<Self, EngineError> {
        let bytes = raw.as_bytes();
        if bytes.len() != 7 || !bytes.starts_with(b"SVK") {
            return Err(EngineError::InvalidSignalId);
        }
        let digits = &bytes[3..7];
        if !digits.iter().all(u8::is_ascii_digit) || digits[0] == b'0' || digits == b"1000" {
            return Err(EngineError::InvalidSignalId);
        }
        let mut buf = [0u8; 7];
        buf.copy_from_slice(bytes);
        Ok(Self(buf))
    }

    /// Returns the canonical ASCII identifier string (for example, `"SVK1001"`).
    #[must_use]
    pub fn as_str(&self) -> &str {
        // Safe because `Self::new` enforces `b"SVK"` + 4 ASCII digits.
        std::str::from_utf8(&self.0).unwrap_or("SVK0000")
    }
}

impl fmt::Display for SignalId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Selected command excerpt plus truncation state (ADR-0009).
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct CommandMark {
    /// Displayed first excerpt, escaped and bounded.
    pub text: EscapedText,
    /// Selected excerpts other than the one shown.
    pub more: u32,
    /// Whether the shown excerpt was shortened.
    pub cut: bool,
}

/// A single deterministic analysis finding with total ordering across all fields.
///
/// Field order defines the canonical sort key so parallel workers inserting into
/// a `BTreeSet<Finding>` always produce identical, tie-free output across OSes.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct Finding {
    /// Finding severity.
    pub severity: Severity,
    /// Permanent rule class identifier (`SVK1001`–`SVK9999`).
    pub signal_id: SignalId,
    /// Validated repository-relative path where the finding occurred.
    pub path: RepoPath,
    /// Optional 1-based line number.
    pub line: Option<u32>,
    /// Optional 1-based column number.
    pub column: Option<u32>,
    /// Optional database entry identifier (for example, `ide.vscode.tasks-folder-open`).
    pub db_entry_id: Option<String>,
    /// Trusted static engine message; `&'static str` keeps untrusted repo text out
    /// of this field so it can only reach output through `snippet` (X20).
    pub message: &'static str,
    /// Optional sanitized snippet from untrusted repository content.
    pub snippet: Option<EscapedText>,
    /// Present when this finding describes the command selected for a database entry.
    pub command: Option<CommandMark>,
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;

    use super::{Finding, Severity, SignalId};
    use crate::error::EngineError;
    use crate::escape::EscapedText;
    use crate::path::RepoPath;

    #[test]
    fn validates_signal_ids() {
        let ok = SignalId::new("SVK1001").expect("valid signal id");
        assert_eq!(ok.as_str(), "SVK1001");

        for bad in [
            "", "SVK", "SVK0000", "SVK0999", "SVK1000", "SVK100", "SVK10001", "ABC1001",
        ] {
            assert_eq!(SignalId::new(bad), Err(EngineError::InvalidSignalId));
        }
    }

    #[test]
    fn severity_orders_from_info_to_critical() {
        assert!(Severity::Info < Severity::Low);
        assert!(Severity::Low < Severity::Medium);
        assert!(Severity::Medium < Severity::High);
        assert!(Severity::High < Severity::Critical);
    }

    #[test]
    fn findings_sort_and_deduplicate_deterministically() {
        let path_a = RepoPath::new(b".vscode/tasks.json".to_vec()).expect("valid");
        let path_b = RepoPath::new(b"package.json".to_vec()).expect("valid");

        let f1 = Finding {
            severity: Severity::High,
            signal_id: SignalId::new("SVK1001").expect("valid"),
            path: path_a.clone(),
            line: Some(4),
            column: Some(3),
            db_entry_id: Some("ide.vscode.tasks-folder-open".to_owned()),
            message: "folderOpen autorun task",
            snippet: Some(EscapedText::from_untrusted(b"runOn: folderOpen")),
            command: None,
        };
        let f2 = Finding {
            severity: Severity::Critical,
            signal_id: SignalId::new("SVK1002").expect("valid"),
            path: path_b,
            line: Some(1),
            column: None,
            db_entry_id: None,
            message: "preinstall script",
            snippet: None,
            command: None,
        };

        let mut set = BTreeSet::new();
        set.insert(f2.clone());
        set.insert(f1.clone());
        set.insert(f1.clone());

        assert_eq!(set.len(), 2);
        let ordered: Vec<Finding> = set.into_iter().collect();
        assert_eq!(ordered[0], f1);
        assert_eq!(ordered[1], f2);
    }
}
