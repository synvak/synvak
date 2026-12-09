//! Classification of one raw tree entry: its kind, or why it is skipped.

use super::store::{MODE_EXECUTABLE, MODE_GITLINK, MODE_REGULAR, MODE_SYMLINK, MODE_TREE};

/// Most path segments a walked file may have (ADR-0006).
pub const MAX_NESTING_DEPTH: usize = 64;

/// Longest accepted single path segment, in bytes (`NAME_MAX` on POSIX).
pub const MAX_SEGMENT_BYTES: usize = 255;

/// Longest accepted full repository path, in bytes (`PATH_MAX` on Linux).
pub const MAX_PATH_BYTES: usize = 4096;

/// Kind of a walked (non-directory) entry, from its git mode.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum EntryKind {
    /// `100644`.
    Regular,
    /// `100755`.
    Executable,
    /// `120000`: the blob holds the link target.
    Symlink,
    /// `160000`: a submodule commit, never descended into.
    Gitlink,
    /// Any other mode, kept raw so analyzers can report it (A7).
    Unknown(u16),
}

impl EntryKind {
    /// Whether a checkout writes this entry as a regular file: `100644`,
    /// `100755`, or a legacy regular mode such as `100664`, which git
    /// canonicalizes to `100644`/`100755` by the owner execute bit.
    ///
    /// # Examples
    ///
    /// ```
    /// use synvak_core::git::EntryKind;
    ///
    /// assert!(EntryKind::Unknown(0o100_664).is_checkout_file());
    /// assert!(!EntryKind::Unknown(0o160_664).is_checkout_file());
    /// assert!(!EntryKind::Symlink.is_checkout_file());
    /// ```
    #[must_use]
    pub const fn is_checkout_file(self) -> bool {
        match self {
            Self::Regular | Self::Executable => true,
            Self::Unknown(mode) => mode & 0o170_000 == 0o100_000,
            Self::Symlink | Self::Gitlink => false,
        }
    }
}

/// Why an entry was not walked.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum SkipReason {
    /// Empty, `.`, `..`, or containing `/`, `\`, or NUL: it could shadow
    /// another path or is not a valid [`RepoPath`] segment.
    BadName,
    /// Named `.git` (any ASCII case), which git refuses to check out.
    GitDir,
    /// A directory whose files would exceed [`MAX_NESTING_DEPTH`].
    TooDeep,
    /// A segment exceeds [`MAX_SEGMENT_BYTES`] or full path exceeds [`MAX_PATH_BYTES`].
    TooLong,
}

/// Returns why the entry `name` (mode `mode`) inside a directory of
/// `depth` segments and `prefix_len` bytes must be skipped, if it must.
pub(super) fn skip_reason(
    name: &[u8],
    mode: u16,
    depth: usize,
    prefix_len: usize,
) -> Option<SkipReason> {
    let full_len = if prefix_len == 0 {
        name.len()
    } else {
        prefix_len.saturating_add(1).saturating_add(name.len())
    };
    if !is_valid_name(name) {
        Some(SkipReason::BadName)
    } else if name.len() > MAX_SEGMENT_BYTES || full_len > MAX_PATH_BYTES {
        Some(SkipReason::TooLong)
    } else if name.eq_ignore_ascii_case(b".git") {
        Some(SkipReason::GitDir)
    } else if mode == MODE_TREE && depth + 1 >= MAX_NESTING_DEPTH {
        Some(SkipReason::TooDeep)
    } else {
        None
    }
}

/// Maps a non-tree git mode to its kind.
pub(super) fn kind(mode: u16) -> EntryKind {
    match mode {
        MODE_REGULAR => EntryKind::Regular,
        MODE_EXECUTABLE => EntryKind::Executable,
        MODE_SYMLINK => EntryKind::Symlink,
        MODE_GITLINK => EntryKind::Gitlink,
        other => EntryKind::Unknown(other),
    }
}

fn is_valid_name(name: &[u8]) -> bool {
    !name.is_empty()
        && name != b"."
        && name != b".."
        && !name.iter().any(|&b| b == b'/' || b == b'\\' || b == 0)
}

#[cfg(test)]
mod tests {
    use super::{EntryKind, MAX_NESTING_DEPTH, SkipReason, kind, skip_reason};

    const FILE: u16 = 0o100_644;
    const TREE: u16 = 0o040_000;

    #[test]
    fn classifies_names() {
        for name in [&b""[..], b".", b"..", b"a/b", b"a\\b", b"a\0b"] {
            assert_eq!(
                skip_reason(name, FILE, 0, 0),
                Some(SkipReason::BadName),
                "{name:?}"
            );
        }
        for name in [&b".git"[..], b".GIT", b".GiT"] {
            assert_eq!(
                skip_reason(name, TREE, 0, 0),
                Some(SkipReason::GitDir),
                "{name:?}"
            );
        }
        for name in [&b"ok"[..], b"...", b".gitignore", b"f\xff", b".vscode"] {
            assert_eq!(skip_reason(name, FILE, 0, 0), None, "{name:?}");
        }
    }

    #[test]
    fn skips_only_directories_at_the_depth_limit() {
        let last = MAX_NESTING_DEPTH - 1;
        assert_eq!(skip_reason(b"d", TREE, last - 1, 0), None);
        assert_eq!(skip_reason(b"d", TREE, last, 0), Some(SkipReason::TooDeep));
        assert_eq!(skip_reason(b"f", FILE, last, 0), None);
    }

    #[test]
    fn maps_modes_without_normalizing() {
        assert_eq!(kind(0o100_644), EntryKind::Regular);
        assert_eq!(kind(0o100_755), EntryKind::Executable);
        assert_eq!(kind(0o120_000), EntryKind::Symlink);
        assert_eq!(kind(0o160_000), EntryKind::Gitlink);
        assert_eq!(kind(0o100_664), EntryKind::Unknown(0o100_664));
    }
}
