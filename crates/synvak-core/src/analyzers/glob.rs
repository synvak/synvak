//! Closed-grammar path glob matcher (ADR-0005 §3).
//!
//! Supported grammar:
//! - POSIX `/` segment separator
//! - Literal bytes within segments
//! - `*` wildcard matching zero or more bytes within a single segment
//! - `**` whole-segment wildcard followed by `/` (`**/`), matching zero or more segments

use crate::path::RepoPath;

#[cfg(test)]
use std::cell::Cell;

#[cfg(test)]
thread_local! {
    static GLOB_TRIES: Cell<u64> = const { Cell::new(0) };
}

/// Returns the number of glob checks attempted on the current test thread.
#[cfg(test)]
pub(crate) fn glob_tries() -> u64 {
    GLOB_TRIES.with(Cell::get)
}

/// Resets the per-thread glob-check counter used by cost regression tests.
#[cfg(test)]
pub(crate) fn reset_glob_tries() {
    GLOB_TRIES.with(|tries| tries.set(0));
}

/// Returns `true` if `path` matches the closed-grammar `pattern`.
///
/// When `case_sensitive` is `false`, ASCII letters are compared
/// case-insensitively (`to_ascii_lowercase`); non-ASCII bytes are compared
/// byte-for-byte.
///
/// Returns `false` if `pattern` is empty or violates the closed glob grammar.
///
/// # Examples
///
/// ```
/// use synvak_core::RepoPath;
/// use synvak_core::analyzers::glob::matches_glob;
///
/// # fn main() -> Result<(), synvak_core::EngineError> {
/// let envrc = RepoPath::new(b"packages/app/.envrc".to_vec())?;
/// assert!(matches_glob("**/.envrc", &envrc, false));
///
/// let tasks = RepoPath::new(b".VSCODE/Tasks.json".to_vec())?;
/// assert!(matches_glob(".vscode/tasks.json", &tasks, false));
/// assert!(!matches_glob(".vscode/tasks.json", &tasks, true));
/// # Ok(())
/// # }
/// ```
#[must_use]
pub fn matches_glob(pattern: &str, path: &RepoPath, case_sensitive: bool) -> bool {
    #[cfg(test)]
    GLOB_TRIES.with(|tries| tries.set(tries.get().saturating_add(1)));
    if !is_valid_glob(pattern) {
        return false;
    }

    let pat_segs: Vec<&[u8]> = pattern.as_bytes().split(|&b| b == b'/').collect();
    let path_segs: Vec<&[u8]> = path.as_bytes().split(|&b| b == b'/').collect();

    match_segments(&pat_segs, &path_segs, case_sensitive)
}

/// Returns `true` if `glob` conforms to the closed path glob grammar (ADR-0005 §3).
#[must_use]
pub fn is_valid_glob(glob: &str) -> bool {
    const FORBIDDEN: &[u8] = b"{}[]?!\\";
    if glob.is_empty()
        || glob
            .bytes()
            .any(|b| FORBIDDEN.contains(&b) || b.is_ascii_control() || b == b' ')
    {
        return false;
    }
    let segments: Vec<&str> = glob.split('/').collect();
    let last = segments.len() - 1;
    segments.iter().enumerate().all(|(i, s)| {
        !s.is_empty() && *s != "." && *s != ".." && (!s.contains("**") || (*s == "**" && i < last))
    })
}

/// Iterative two-pointer wildcard matcher at the segment level (`**` = zero or more segments).
fn match_segments(pat: &[&[u8]], path: &[&[u8]], case_sensitive: bool) -> bool {
    let (mut pi, mut si) = (0usize, 0usize);
    let (mut star_pi, mut star_si) = (None, 0usize);

    while si < path.len() {
        if pi < pat.len() && pat[pi] == b"**" {
            star_pi = Some(pi);
            star_si = si;
            pi += 1;
        } else if pi < pat.len() && match_segment_bytes(pat[pi], path[si], case_sensitive) {
            pi += 1;
            si += 1;
        } else if let Some(sp) = star_pi {
            pi = sp + 1;
            star_si += 1;
            si = star_si;
        } else {
            return false;
        }
    }

    while pi < pat.len() && pat[pi] == b"**" {
        pi += 1;
    }

    pi == pat.len()
}

/// Iterative two-pointer wildcard matcher within a single segment (`*` = zero or more bytes).
fn match_segment_bytes(pat: &[u8], seg: &[u8], case_sensitive: bool) -> bool {
    let (mut pi, mut si) = (0usize, 0usize);
    let (mut star_pi, mut star_si) = (None, 0usize);

    while si < seg.len() {
        if pi < pat.len() && pat[pi] == b'*' {
            star_pi = Some(pi);
            star_si = si;
            pi += 1;
        } else if pi < pat.len() && bytes_eq(pat[pi], seg[si], case_sensitive) {
            pi += 1;
            si += 1;
        } else if let Some(sp) = star_pi {
            pi = sp + 1;
            star_si += 1;
            si = star_si;
        } else {
            return false;
        }
    }

    while pi < pat.len() && pat[pi] == b'*' {
        pi += 1;
    }

    pi == pat.len()
}

#[inline]
fn bytes_eq(a: u8, b: u8, case_sensitive: bool) -> bool {
    if case_sensitive {
        a == b
    } else {
        a.eq_ignore_ascii_case(&b)
    }
}

#[cfg(test)]
mod tests {
    use super::matches_glob;
    use crate::path::RepoPath;

    fn rp(raw: &[u8]) -> RepoPath {
        RepoPath::new(raw.to_vec()).expect("valid repo path")
    }

    #[test]
    fn exact_and_case_sensitivity() {
        assert!(matches_glob(
            ".vscode/tasks.json",
            &rp(b".vscode/tasks.json"),
            false
        ));
        assert!(matches_glob(
            ".vscode/tasks.json",
            &rp(b".VSCODE/Tasks.JSON"),
            false
        ));
        assert!(!matches_glob(
            ".vscode/tasks.json",
            &rp(b".VSCODE/Tasks.JSON"),
            true
        ));
        assert!(matches_glob(
            ".vscode/tasks.json",
            &rp(b".vscode/tasks.json"),
            true
        ));
    }

    #[test]
    fn single_star_stays_within_segment() {
        assert!(matches_glob(
            "*.code-workspace",
            &rp(b"app.code-workspace"),
            false
        ));
        assert!(matches_glob(
            "*.code-workspace",
            &rp(b".code-workspace"),
            false
        ));
        assert!(!matches_glob(
            "*.code-workspace",
            &rp(b"dir/app.code-workspace"),
            false
        ));
        assert!(matches_glob("a*b*c", &rp(b"axxxbyyyc"), false));
        assert!(!matches_glob("a*b*c", &rp(b"axxxbyyy"), false));
    }

    #[test]
    fn double_star_matches_zero_or_more_segments() {
        assert!(matches_glob("**/.envrc", &rp(b".envrc"), false));
        assert!(matches_glob("**/.envrc", &rp(b"a/.envrc"), false));
        assert!(matches_glob("**/.envrc", &rp(b"a/b/c/.envrc"), false));
        assert!(!matches_glob("**/.envrc", &rp(b"a/.envrc.bak"), false));

        assert!(matches_glob("a/**/b", &rp(b"a/b"), false));
        assert!(matches_glob("a/**/b", &rp(b"a/x/b"), false));
        assert!(matches_glob("a/**/b", &rp(b"a/x/y/b"), false));
        assert!(!matches_glob("a/**/b", &rp(b"a/x/c"), false));
    }

    #[test]
    fn invalid_globs_and_non_utf8_paths() {
        for bad in ["", "/a", "a/", "a/**/b/**", "a/**", "**", "{a,b}", "[a]"] {
            assert!(!matches_glob(bad, &rp(b"a"), false), "{bad}");
        }

        let non_utf8 = rp(b"dir/\xff/.envrc");
        assert!(matches_glob("**/.envrc", &non_utf8, false));
        assert!(!matches_glob("dir/a/.envrc", &non_utf8, false));
    }
}
