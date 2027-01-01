//! `synvak explain`: what a signal id or a `synvak-db` entry id means
//! (ADR-0009 §1).
//!
//! Signal ids are permanent; the catalog below is the single place their
//! meaning is written down, and a test keeps it in step with `signals.rs`.

use synvak_db::{Db, Entry};

use crate::analyzers::signals::{
    SVK_AUTORUN_MATCH, SVK_CASE_COLLISION, SVK_CONFIG_EXPIRY, SVK_CONFIG_TAMPER, SVK_DUPLICATE_KEY,
    SVK_GITATTRIBUTES_EVASION, SVK_SENSITIVE_FILENAME, SVK_SUSPICIOUS_MODE, SVK_SYMLINK_ANOMALY,
    SVK_UNANALYZED_FILE, SVK_UNANALYZED_TREE_ENTRY, entry_severity,
};
use crate::finding::Severity;

/// Lifecycle of a signal id; ids are never deleted or reused (ADR-0009 §1).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SignalStatus {
    /// Emitted by the current engine.
    Active,
}

impl SignalStatus {
    /// Returns the canonical lowercase status string.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Active => "active",
        }
    }
}

/// Static description of one permanent signal id.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SignalInfo {
    /// Permanent id, for example `SVK1001`.
    pub id: &'static str,
    /// Lifecycle status.
    pub status: SignalStatus,
    /// One-line summary.
    pub title: &'static str,
    /// What triggers the signal and why it matters.
    pub description: &'static str,
    /// How the severity of its findings is decided.
    pub severity: &'static str,
}

/// Every signal id the engine can emit, in id order.
pub const SIGNALS: &[SignalInfo] = &[
    SignalInfo {
        id: SVK_AUTORUN_MATCH,
        status: SignalStatus::Active,
        title: "file matches a synvak-db autorun entry",
        description: "A path matches a synvak-db entry: a file that a tool runs or trusts \
            without an explicit user command, such as an editor task that runs when a folder \
            opens, or a file that only instructs an AI agent. Also reported when a script that such a file runs is new, changed, or newly referenced. The \
            finding names the entry; run `synvak explain <entry id>` for its \
            evidence.",
        severity: "derived from the entry's tools: critical for automatic with no gate, high \
            for automatic or after consent, medium for a conventional command, low when it is \
            opt-in; low for agent instruction files; info for entries that are no longer active",
    },
    SignalInfo {
        id: SVK_DUPLICATE_KEY,
        status: SignalStatus::Active,
        title: "duplicate key in a JSON or JSONC file (X22)",
        description: "An object in a catalog JSON/JSONC file repeats a key. Parsers disagree on \
            which value wins, so a reviewer can read one value while the tool uses another.",
        severity: "high",
    },
    SignalInfo {
        id: SVK_CASE_COLLISION,
        status: SignalStatus::Active,
        title: "paths that differ only in ASCII case",
        description: "Two repository paths are equal ignoring ASCII case. On case-insensitive \
            file systems only one survives checkout, so what runs can differ from what was \
            reviewed.",
        severity: "high",
    },
    SignalInfo {
        id: SVK_SYMLINK_ANOMALY,
        status: SignalStatus::Active,
        title: "symlink anomaly (X6)",
        description: "A symlink points outside the repository, has an invalid or oversized \
            target, exceeds the hop limit or loops, or dangles at a catalog path.",
        severity: "high",
    },
    SignalInfo {
        id: SVK_SUSPICIOUS_MODE,
        status: SignalStatus::Active,
        title: "unexpected git file mode (A7)",
        description: "A tree entry has a git mode outside the known set, a catalog \
            configuration file is committed with the executable bit, or in diff mode an \
            existing path changes entry type between a regular file, a symlink, and a gitlink.",
        severity: "high for an unknown mode or a transition to symlink/gitlink, medium for an \
            executable configuration file or a transition back to a regular file",
    },
    SignalInfo {
        id: SVK_SENSITIVE_FILENAME,
        status: SignalStatus::Active,
        title: "sensitive or credential filename (D2)",
        description: "A file name that usually holds secrets is committed, such as `.env`, \
            `.npmrc`, `.netrc`, an SSH private key, or a `.pem`/`.key`/`.p12`/`.pfx` file. \
            Template names ending in `.example`, `.sample`, `.template` or `.dist` (`.env.example`, \
            `.env.local.sample`) and public-only `.pem` certificates are excluded. \
            Filename checks catch accidental commits only; renaming a secret file evades them.",
        severity: "high for private key material in a `.pem` file, medium for other sensitive \
            filenames or unreadable `.pem` files, low under test/fixture directories",
    },
    SignalInfo {
        id: SVK_GITATTRIBUTES_EVASION,
        status: SignalStatus::Active,
        title: "gitattributes review evasion or driver hook (A9)",
        description: "A `.gitattributes` rule configures a custom git driver (`filter=`, `diff=`, \
            `merge=`) or hides/collapses files from diff review (`-diff`, `binary`, \
            `linguist-generated`, `linguist-vendored`).",
        severity: "high for custom driver hooks or hiding code/config/broad paths, medium for \
            LFS/union drivers or narrow non-asset paths, low for routine binary asset extensions",
    },
    SignalInfo {
        id: SVK_UNANALYZED_FILE,
        status: SignalStatus::Active,
        title: "catalog file could not be analyzed",
        description: "A Tier 1 file, a catalog configuration or a script it references, \
            exceeds its size budget or fails to parse. It is reported instead of skipped so a \
            corrupted or inflated config cannot hide what it runs.",
        severity: "high, or critical when the path matches an active auto+none entry that executes directly; \
            in diff, medium for a strict JSON syntax error in a file that did not change",
    },
    SignalInfo {
        id: SVK_UNANALYZED_TREE_ENTRY,
        status: SignalStatus::Active,
        title: "git tree entry skipped during the walk",
        description: "A tree entry was not walked: its name is invalid, it is a nested `.git`, \
            or it is nested deeper than the limit. Its contents were not analyzed.",
        severity: "high, or critical when the path matches an active auto+none entry that executes directly",
    },
    SignalInfo {
        id: SVK_CONFIG_TAMPER,
        status: SignalStatus::Active,
        title: "synvak.toml policy file modified in diff",
        description: "A diff added, modified, removed, or replaced `synvak.toml` (including \
            ASCII case variants, symlinks, gitlinks, or directory replacements). Policy changes \
            are never applied to the PR that introduces them and always require review.",
        severity: "high",
    },
    SignalInfo {
        id: SVK_CONFIG_EXPIRY,
        status: SignalStatus::Active,
        title: "synvak.toml ignore rule expired, over-cap, or unverifiable",
        description: "An `[[ignore]]` rule with `expires` is past its expiry date, exceeds the \
            365-day maximum relative to the base commit committer date, or has no base commit \
            date to validate against. The rule is not applied (fail-closed).",
        severity: "medium",
    },
];

/// What an `explain` query resolved to.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Explained<'db> {
    /// A permanent signal id.
    Signal(&'static SignalInfo),
    /// A `synvak-db` entry, with the severity its findings get.
    Entry {
        /// The entry.
        entry: &'db Entry,
        /// Severity of `SVK1001` findings for this entry.
        severity: Severity,
    },
}

/// Looks `id` up as a signal id first, then as a `synvak-db` entry id.
///
/// # Examples
///
/// ```
/// use synvak_core::Db;
/// use synvak_core::explain::{Explained, explain};
///
/// # fn main() -> Result<(), synvak_db::DbError> {
/// let db = Db::embedded()?;
/// assert!(matches!(explain(db, "SVK1001"), Some(Explained::Signal(_))));
/// assert!(matches!(explain(db, "shell.direnv.envrc"), Some(Explained::Entry { .. })));
/// assert_eq!(explain(db, "nope"), None);
/// # Ok(())
/// # }
/// ```
#[must_use]
pub fn explain<'db>(db: &'db Db, id: &str) -> Option<Explained<'db>> {
    if let Some(info) = SIGNALS.iter().find(|s| s.id == id) {
        return Some(Explained::Signal(info));
    }
    db.entries()
        .iter()
        .find(|e| e.id == id)
        .map(|entry| Explained::Entry {
            entry,
            severity: entry_severity(entry),
        })
}

#[cfg(test)]
mod tests {
    use super::SIGNALS;
    use crate::finding::SignalId;

    #[test]
    fn catalog_ids_are_valid_unique_and_sorted() {
        for pair in SIGNALS.windows(2) {
            assert!(
                pair[0].id < pair[1].id,
                "{} then {}",
                pair[0].id,
                pair[1].id
            );
        }
        for info in SIGNALS {
            assert!(SignalId::new(info.id).is_ok(), "{}", info.id);
        }
    }
}
