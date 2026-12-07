//! Quote-aware lexical tokenizer and project-root prefix normalization for X25.

/// Shell-like separators outside quotes.
const SEPARATORS: &[u8] = b" \t\r\n;|&<>()=`";

/// Known project-root variable prefixes used in VS Code, Claude Code, npm, and
/// shell hooks (with either `/` or `\` separator).
const ROOT_PREFIXES: &[&[u8]] = &[
    b"${workspaceFolder}/",
    b"${workspaceFolder}\\",
    b"${workspaceRoot}/",
    b"${workspaceRoot}\\",
    b"$CLAUDE_PROJECT_DIR/",
    b"$CLAUDE_PROJECT_DIR\\",
    b"${CLAUDE_PROJECT_DIR}/",
    b"${CLAUDE_PROJECT_DIR}\\",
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

/// Splits a command string into lexical word tokens while respecting single
/// and double quotes (including adjacent quoted/unquoted concatenation such as
/// `"$CLAUDE_PROJECT_DIR"/scripts/x.sh` and quoted spaces `"./my hook.sh"`).
pub(super) fn tokenize(s: &str) -> Vec<Vec<u8>> {
    let mut out = Vec::new();
    let mut cur = Vec::new();
    let mut quote: Option<u8> = None;

    for &b in s.as_bytes() {
        match quote {
            Some(q) if b == q => {
                quote = None;
            }
            Some(_) => {
                cur.push(b);
            }
            None if b == b'\'' || b == b'"' => {
                quote = Some(b);
            }
            None if SEPARATORS.contains(&b) => {
                if !cur.is_empty() {
                    out.push(std::mem::take(&mut cur));
                }
            }
            None => {
                cur.push(b);
            }
        }
    }
    if !cur.is_empty() {
        out.push(cur);
    }
    out
}

/// Strips a recognized project-root variable prefix (e.g. `$CLAUDE_PROJECT_DIR/`
/// or `${workspaceFolder}/`) from `token`, returning `(stripped, was_root_prefixed)`.
pub(super) fn strip_root_prefix(token: &[u8]) -> (&[u8], bool) {
    for prefix in ROOT_PREFIXES {
        if let Some(rest) = token.strip_prefix(*prefix) {
            return (rest, true);
        }
    }
    (token, false)
}

#[cfg(test)]
mod tests {
    use super::{strip_root_prefix, tokenize};

    #[test]
    fn tokenize_splits_operators_and_preserves_quoted_paths() {
        let got = tokenize("node ./a.js;sh 'b.sh'&&x --c=d.sh");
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
        let got = tokenize(r#"sh "./scripts/my hook.sh" && sh "$CLAUDE_PROJECT_DIR"/scripts/x.sh"#);
        let want: Vec<Vec<u8>> = [
            &b"sh"[..],
            b"./scripts/my hook.sh",
            b"sh",
            b"$CLAUDE_PROJECT_DIR/scripts/x.sh",
        ]
        .into_iter()
        .map(ToOwned::to_owned)
        .collect();
        assert_eq!(got, want);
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
}
