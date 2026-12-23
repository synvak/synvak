//! Variables of X25 command tokens: project-root prefixes and path separators.

use std::borrow::Cow;

/// VS Code and Cursor spellings of the OS path separator.
const SEPARATOR_VARS: &[&[u8]] = &[b"${/}", b"${pathSeparator}"];

/// Known project-root variable prefixes used in VS Code, Claude Code, Gemini CLI,
/// Cursor, npm, and shell hooks (with either `/` or `\` separator).
const ROOT_PREFIXES: &[&[u8]] = &[
    b"${workspaceFolder}/",
    b"${workspaceFolder}\\",
    b"${workspaceRoot}/",
    b"${workspaceRoot}\\",
    b"$CLAUDE_PROJECT_DIR/",
    b"$CLAUDE_PROJECT_DIR\\",
    b"${CLAUDE_PROJECT_DIR}/",
    b"${CLAUDE_PROJECT_DIR}\\",
    b"$GEMINI_PROJECT_DIR/",
    b"$GEMINI_PROJECT_DIR\\",
    b"${GEMINI_PROJECT_DIR}/",
    b"${GEMINI_PROJECT_DIR}\\",
    b"$GEMINI_CWD/",
    b"$GEMINI_CWD\\",
    b"${GEMINI_CWD}/",
    b"${GEMINI_CWD}\\",
    b"$CURSOR_PROJECT_DIR/",
    b"$CURSOR_PROJECT_DIR\\",
    b"${CURSOR_PROJECT_DIR}/",
    b"${CURSOR_PROJECT_DIR}\\",
    b"$PWD/",
    b"$PWD\\",
    b"${PWD}/",
    b"${PWD}\\",
    b"$INIT_CWD/",
    b"$INIT_CWD\\",
    b"${INIT_CWD}/",
    b"${INIT_CWD}\\",
    b"~+/",
];

/// Variables also recognized in PowerShell's `$env:NAME` form (Gemini CLI runs
/// hooks with PowerShell on Windows).
const POWERSHELL_ROOTS: &[&[u8]] = &[
    b"GEMINI_PROJECT_DIR",
    b"GEMINI_CWD",
    b"CLAUDE_PROJECT_DIR",
    b"CURSOR_PROJECT_DIR",
];

/// Rewrites `${/}` and `${pathSeparator}` to `/`. A token that holds one is
/// charged its raw length before anything is allocated, so it cannot shrink its
/// way under the work budget. Returns `None` once the budget is spent.
pub(super) fn expand_separators<'a>(
    token: &'a [u8],
    work_bytes_left: &mut usize,
) -> Option<Cow<'a, [u8]>> {
    let var_at = |i: usize| {
        SEPARATOR_VARS
            .iter()
            .find(|var| token[i..].starts_with(var))
    };
    if !(0..token.len()).any(|i| var_at(i).is_some()) {
        return Some(Cow::Borrowed(token));
    }
    let Some(left) = work_bytes_left.checked_sub(token.len()) else {
        *work_bytes_left = 0;
        return None;
    };
    *work_bytes_left = left;
    let mut out = Vec::with_capacity(token.len());
    let mut i = 0;
    while i < token.len() {
        if let Some(var) = var_at(i) {
            out.push(b'/');
            i += var.len();
        } else {
            out.push(token[i]);
            i += 1;
        }
    }
    Some(Cow::Owned(out))
}

/// Strips a recognized project-root variable prefix (e.g. `$CLAUDE_PROJECT_DIR/`,
/// `$GEMINI_PROJECT_DIR/`, `$GEMINI_CWD/` or `${workspaceFolder}/`) from `token`,
/// returning `(stripped, was_root_prefixed)`.
pub(super) fn strip_root_prefix(token: &[u8]) -> (&[u8], bool) {
    for prefix in ROOT_PREFIXES {
        if let Some(rest) = token.strip_prefix(*prefix) {
            return (rest, true);
        }
    }
    strip_powershell_prefix(token).map_or((token, false), |rest| (rest, true))
}

/// Accepts `$env:NAME` and `${env:NAME}`. PowerShell ignores case in variable
/// names, unlike the POSIX prefixes above.
fn strip_powershell_prefix(token: &[u8]) -> Option<&[u8]> {
    let body = token.strip_prefix(b"$")?;
    let (body, close) = match body.strip_prefix(b"{") {
        Some(inner) => (inner, &b"}"[..]),
        None => (body, &b""[..]),
    };
    let (scope, path) = (body.get(..4)?, body.get(4..)?);
    let end = path.iter().position(|&b| b == b'/' || b == b'\\')?;
    let var = path[..end].strip_suffix(close)?;
    let known = POWERSHELL_ROOTS
        .iter()
        .any(|name| name.eq_ignore_ascii_case(var));
    (scope.eq_ignore_ascii_case(b"env:") && known).then(|| &path[end + 1..])
}

#[cfg(test)]
mod tests {
    use super::{expand_separators, strip_root_prefix};

    #[test]
    fn expand_separators_charges_only_tokens_that_hold_one() {
        let mut left = 100;
        let plain = expand_separators(b"${workspaceFolder}/x.sh", &mut left).expect("plain");
        assert_eq!((&*plain, left), (&b"${workspaceFolder}/x.sh"[..], 100));

        let token = b"a${/}b${pathSeparator}c${other}";
        let got = expand_separators(token, &mut left).expect("within budget");
        assert_eq!(&*got, b"a/b/c${other}");
        assert_eq!(left, 100 - token.len());

        let mut short = token.len() - 1;
        assert!(expand_separators(token, &mut short).is_none());
        assert_eq!(short, 0);
    }

    #[test]
    fn strip_root_prefix_recognizes_every_cursor_form() {
        for token in [
            &b"$CURSOR_PROJECT_DIR/x.sh"[..],
            br"$CURSOR_PROJECT_DIR\x.sh",
            b"${CURSOR_PROJECT_DIR}/x.sh",
            br"${CURSOR_PROJECT_DIR}\x.sh",
            b"$env:CURSOR_PROJECT_DIR/x.sh",
            br"${env:cursor_project_dir}\x.sh",
        ] {
            assert_eq!(strip_root_prefix(token), (&b"x.sh"[..], true));
        }
    }

    #[test]
    fn strip_root_prefix_recognizes_official_variables() {
        assert_eq!(
            strip_root_prefix(b"$CLAUDE_PROJECT_DIR/scripts/x.sh"),
            (&b"scripts/x.sh"[..], true)
        );
        assert_eq!(
            strip_root_prefix(b"${workspaceRoot}/scripts/x.sh"),
            (&b"scripts/x.sh"[..], true)
        );
        assert_eq!(
            strip_root_prefix(b"$PWD/scripts/x.sh"),
            (&b"scripts/x.sh"[..], true)
        );
        assert_eq!(
            strip_root_prefix(b"scripts/x.sh"),
            (&b"scripts/x.sh"[..], false)
        );
    }

    #[test]
    fn strip_root_prefix_recognizes_every_gemini_form() {
        // Gemini's hook runner points both variables at the project folder.
        for var in ["GEMINI_PROJECT_DIR", "GEMINI_CWD"] {
            for token in [
                format!("${var}/x.sh"),
                format!("${var}\\x.sh"),
                format!("${{{var}}}/x.sh"),
                format!("${{{var}}}\\x.sh"),
            ] {
                assert_eq!(
                    strip_root_prefix(token.as_bytes()),
                    (&b"x.sh"[..], true),
                    "{token}"
                );
            }
        }
    }

    #[test]
    fn strip_root_prefix_recognizes_powershell_env_in_any_case() {
        for token in [
            &b"$env:GEMINI_PROJECT_DIR/x.sh"[..],
            br"$env:GEMINI_CWD\x.sh",
            b"$env:CLAUDE_PROJECT_DIR/x.sh",
            b"$Env:gemini_project_dir/x.sh",
            b"${env:GEMINI_PROJECT_DIR}/x.sh",
            br"${Env:gemini_cwd}\x.sh",
        ] {
            assert_eq!(strip_root_prefix(token), (&b"x.sh"[..], true));
        }
        // A longer name is another variable; POSIX names stay case-sensitive.
        for token in [
            &b"$env:GEMINI_PROJECT_DIR_X/x.sh"[..],
            b"$gemini_project_dir/x.sh",
            b"${env:GEMINI_PROJECT_DIR/x.sh",
            b"$env:GEMINI_PROJECT_DIR}/x.sh",
        ] {
            assert_eq!(strip_root_prefix(token), (token, false));
        }
    }
}
