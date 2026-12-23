//! Union lexical tokenizer (POSIX with backslash escapes + naive separator pass)
//! and project-root prefix normalization for X25.

use std::collections::BTreeSet;

use crate::git::MAX_NESTING_DEPTH;
use crate::path::RepoPath;

/// Shell-like separators outside quotes.
const SEPARATORS: &[u8] = b" \t\r\n;|&<>()=`";

/// Known project-root variable prefixes used in VS Code, Claude Code, Gemini CLI,
/// npm, and shell hooks (with either `/` or `\` separator).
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
const POWERSHELL_ROOTS: &[&[u8]] = &[b"GEMINI_PROJECT_DIR", b"GEMINI_CWD", b"CLAUDE_PROJECT_DIR"];

/// Splits a command string into candidate lexical tokens using the union of:
/// 1. A POSIX-aware pass honoring backslash escapes (`\` outside quotes and
///    `\"`/`\\`/`\$`/`\`` inside double quotes; literal inside single quotes),
///    preserving quoted paths with spaces and adjacent concatenation such as
///    `"$CLAUDE_PROJECT_DIR"/scripts/x.sh`.
/// 2. A naive pass that treats quotes as separators so quote desynchronization
///    (unclosed quotes, `cmd.exe` `^"` escapes, or unquoted Windows backslash
///    paths) can never swallow subsequent script tokens.
///
/// Returns `None` as soon as either pass, or their union, exceeds `limit`
/// tokens, so a hostile 1 MiB command never materializes ~500k tokens.
pub(super) fn tokenize(s: &str, limit: usize) -> Option<Vec<Vec<u8>>> {
    let bytes = s.as_bytes();
    let mut out = tokenize_posix(bytes, limit)?;
    let mut seen: BTreeSet<Vec<u8>> = out.iter().cloned().collect();
    for tok in tokenize_naive(bytes, limit)? {
        if seen.insert(tok.clone()) {
            push_capped(&mut out, tok, limit)?;
        }
    }
    Some(out)
}

fn push_capped(out: &mut Vec<Vec<u8>>, tok: Vec<u8>, limit: usize) -> Option<()> {
    if out.len() >= limit {
        return None;
    }
    out.push(tok);
    Some(())
}

fn tokenize_posix(bytes: &[u8], limit: usize) -> Option<Vec<Vec<u8>>> {
    let mut out = Vec::new();
    let mut cur = Vec::new();
    let mut quote: Option<u8> = None;
    let mut i = 0;

    while i < bytes.len() {
        let b = bytes[i];
        match quote {
            Some(b'\'') => {
                if b == b'\'' {
                    quote = None;
                } else {
                    cur.push(b);
                }
            }
            Some(b'"') => {
                if b == b'"' {
                    quote = None;
                } else if b == b'\\' && i + 1 < bytes.len() {
                    let next = bytes[i + 1];
                    if matches!(next, b'"' | b'\\' | b'$' | b'`') {
                        cur.push(next);
                    } else {
                        cur.push(b);
                        cur.push(next);
                    }
                    i += 1;
                } else {
                    cur.push(b);
                }
            }
            Some(_) => unreachable!("only single and double quotes enter quote mode"),
            None if b == b'\\' => {
                if i + 1 < bytes.len() {
                    cur.push(bytes[i + 1]);
                    i += 1;
                } else {
                    cur.push(b);
                }
            }
            None if b == b'\'' || b == b'"' => {
                quote = Some(b);
            }
            None if SEPARATORS.contains(&b) => {
                if !cur.is_empty() {
                    push_capped(&mut out, std::mem::take(&mut cur), limit)?;
                }
            }
            None => {
                cur.push(b);
            }
        }
        i += 1;
    }
    if !cur.is_empty() {
        push_capped(&mut out, cur, limit)?;
    }
    Some(out)
}

fn tokenize_naive(bytes: &[u8], limit: usize) -> Option<Vec<Vec<u8>>> {
    let mut out = Vec::new();
    let mut cur = Vec::new();
    for &b in bytes {
        if SEPARATORS.contains(&b) || b == b'"' || b == b'\'' {
            if !cur.is_empty() {
                push_capped(&mut out, std::mem::take(&mut cur), limit)?;
            }
        } else {
            cur.push(b);
        }
    }
    if !cur.is_empty() {
        push_capped(&mut out, cur, limit)?;
    }
    Some(out)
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

/// Joins `rel` onto `dir`, folding `.` and `..` lexically; `None` above the root
/// or beyond [`MAX_NESTING_DEPTH`].
pub(super) fn join_normalized(dir: &[u8], rel: &[u8]) -> Option<RepoPath> {
    let mut segments: Vec<&[u8]> = dir
        .split(|&b| b == b'/')
        .filter(|s| !s.is_empty())
        .collect();
    for seg in rel.split(|&b| b == b'/') {
        match seg {
            b"" | b"." => {}
            b".." => {
                segments.pop()?;
            }
            s => {
                segments.push(s);
                if segments.len() > MAX_NESTING_DEPTH + 1 {
                    return None;
                }
            }
        }
    }
    RepoPath::new(segments.join(&b'/')).ok()
}

#[cfg(test)]
mod tests {
    use super::{join_normalized, strip_root_prefix, tokenize};

    #[test]
    fn tokenize_splits_operators_and_preserves_quoted_paths() {
        let got = tokenize("node ./a.js;sh 'b.sh'&&x --c=d.sh", usize::MAX).expect("within limit");
        let want: Vec<Vec<u8>> = [
            &b"node"[..],
            b"./a.js",
            b"sh",
            b"b.sh",
            b"x",
            b"--c",
            b"d.sh",
        ]
        .into_iter()
        .map(ToOwned::to_owned)
        .collect();
        assert_eq!(got, want);
    }

    #[test]
    fn tokenize_handles_quoted_spaces_and_claude_project_dir() {
        let got = tokenize(
            r#"sh "./scripts/my hook.sh" && sh "$CLAUDE_PROJECT_DIR"/scripts/x.sh"#,
            usize::MAX,
        )
        .expect("within limit");
        assert!(got.contains(&b"./scripts/my hook.sh".to_vec()));
        assert!(got.contains(&b"$CLAUDE_PROJECT_DIR/scripts/x.sh".to_vec()));
    }

    #[test]
    fn tokenize_resists_backslash_escapes_and_quote_desync() {
        let escaped_unquoted =
            tokenize(r#"echo \"; sh evil.sh"#, usize::MAX).expect("within limit");
        assert!(escaped_unquoted.contains(&b"evil.sh".to_vec()));

        let escaped_in_double =
            tokenize(r#"echo "a\"b" && sh evil.sh"#, usize::MAX).expect("within limit");
        assert!(escaped_in_double.contains(&b"evil.sh".to_vec()));

        let cmd_caret = tokenize(r#"echo ^" & evil.cmd"#, usize::MAX).expect("within limit");
        assert!(cmd_caret.contains(&b"evil.cmd".to_vec()));

        let unclosed = tokenize(r#"echo "unclosed; sh evil.sh"#, usize::MAX).expect("within limit");
        assert!(unclosed.contains(&b"evil.sh".to_vec()));

        let win_path = tokenize(r#"cmd /c scripts\evil.cmd"#, usize::MAX).expect("within limit");
        assert!(win_path.contains(&br"scripts\evil.cmd".to_vec()));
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

    #[test]
    fn join_normalized_folds_dots_and_rejects_escapes() {
        let p = join_normalized(b"sub/.vscode", b"../scripts/./x.sh").expect("inside");
        assert_eq!(p.as_bytes(), b"sub/scripts/x.sh");
        assert!(join_normalized(b"", b"../x.sh").is_none());
        assert!(join_normalized(b"", b".").is_none());
    }
}

#[cfg(test)]
mod limit_tests {
    use super::tokenize;

    #[test]
    fn tokenize_stops_at_the_token_limit() {
        let many = "a ".repeat(1000);
        assert!(tokenize(&many, 999).is_none());
        assert_eq!(tokenize(&many, 1000).map(|t| t.len()), Some(1000));
        // The union of both passes is capped too.
        assert!(tokenize(r#"'x y'"#, 2).is_none());
        assert_eq!(tokenize(r#"'x y'"#, 3).map(|t| t.len()), Some(3));
    }
}
