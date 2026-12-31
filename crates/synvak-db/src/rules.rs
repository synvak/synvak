//! Field-level rules shared by entry validation (ADR-0005 §3–4).

use crate::hidden::is_hidden_or_control;

pub(crate) fn has_duplicates<T: Ord>(items: &[T]) -> bool {
    let mut sorted: Vec<&T> = items.iter().collect();
    sorted.sort();
    sorted.windows(2).any(|w| w[0] == w[1])
}

/// `^[a-z0-9]+(\.[a-z0-9-]+){2}$` without pulling in a regex engine.
pub(crate) fn is_valid_id(id: &str) -> bool {
    let parts: Vec<&str> = id.split('.').collect();
    let lower_digit = |c: u8| c.is_ascii_lowercase() || c.is_ascii_digit();
    parts.len() == 3
        && parts.iter().all(|p| !p.is_empty())
        && parts[0].bytes().all(lower_digit)
        && parts[1..]
            .iter()
            .all(|p| p.bytes().all(|c| lower_digit(c) || c == b'-'))
}

/// Closed grammar: literals, `*` within a segment, and whole `**` segments
/// that must be followed by another segment (`**/`).
pub(crate) fn is_valid_glob(glob: &str) -> bool {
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

pub(crate) fn is_valid_selector(selector: &[String]) -> bool {
    !selector.is_empty() && selector.iter().all(|s| !s.is_empty())
}

pub(crate) fn is_https_url(url: &str) -> bool {
    url.len() > "https://".len()
        && url.starts_with("https://")
        && !url.chars().any(|c| c.is_whitespace() || c.is_control())
}

/// Shape check only (`YYYY-MM-DD`, month 01–12, day 01–31); calendar
/// correctness is not worth a date library for an authoring field.
pub(crate) fn is_date(date: &str) -> bool {
    let b = date.as_bytes();
    let digits = |r: std::ops::Range<usize>| b[r].iter().all(u8::is_ascii_digit);
    let num = |r: std::ops::Range<usize>| date[r].parse::<u8>().unwrap_or(0);
    b.len() == 10
        && b[4] == b'-'
        && b[7] == b'-'
        && digits(0..4)
        && digits(5..7)
        && digits(8..10)
        && (1..=12).contains(&num(5..7))
        && (1..=31).contains(&num(8..10))
}

/// E1 check on `db/` text: among control and invisible characters only LF and
/// TAB are allowed, so no entry or fixture can hide or reorder text from a
/// reviewer (ADR-0005 §4, ADR-0007). Uses the shared table in `crate::hidden`
/// (ADR-0018 §5). Fixture payloads that need these characters go in
/// `content_base64`.
pub(crate) fn has_hidden_chars(text: &str) -> bool {
    text.chars()
        .any(|c| !matches!(c, '\n' | '\t') && is_hidden_or_control(c))
}

/// E1 over a whole TOML document: the raw text (comments included) and every
/// decoded key and string, because TOML escapes hide characters from a
/// raw-text check.
pub(crate) fn toml_has_hidden_chars(text: &str) -> bool {
    fn walk(value: &toml::Value) -> bool {
        match value {
            toml::Value::String(s) => has_hidden_chars(s),
            toml::Value::Array(items) => items.iter().any(walk),
            toml::Value::Table(table) => table.iter().any(|(k, v)| has_hidden_chars(k) || walk(v)),
            _ => false,
        }
    }
    has_hidden_chars(text)
        || text
            .parse::<toml::Table>()
            .is_ok_and(|t| t.iter().any(|(k, v)| has_hidden_chars(k) || walk(v)))
}

/// Fixture paths are raw bytes (`path_base64` allows non-UTF-8 names), so this
/// checks bytes; `RepoPath` in `synvak-core` validates them again when trees
/// are built (PR 6).
pub(crate) fn is_valid_fixture_path(path: &[u8]) -> bool {
    !path.is_empty()
        && !path.contains(&0)
        && path
            .split(|&b| b == b'/')
            .all(|s| !s.is_empty() && s != b"." && s != b"..")
}

#[cfg(test)]
mod tests {
    use super::{
        has_hidden_chars, is_date, is_valid_fixture_path, is_valid_glob, is_valid_id,
        toml_has_hidden_chars,
    };

    #[test]
    fn validates_ids() {
        assert!(is_valid_id("ide.vscode.tasks-folder-open"));
        for bad in [
            "",
            "ide.vscode",
            "a.b.c.d",
            "Ide.vscode.x",
            "ide-x.vscode.x",
            "ide..x",
            "ide.vs code.x",
        ] {
            assert!(!is_valid_id(bad), "{bad}");
        }
    }

    #[test]
    fn validates_closed_glob_grammar() {
        for ok in [
            ".vscode/tasks.json",
            "**/package.json",
            "*.code-workspace",
            "a/**/b",
        ] {
            assert!(is_valid_glob(ok), "{ok}");
        }
        for bad in [
            "", "/abs", "dir/", "a//b", "./a", "a/../b", "**", "a/**", "a**/b", "{a,b}", "[ab]",
            "a?", "!a", "a\\b", "a b",
        ] {
            assert!(!is_valid_glob(bad), "{bad}");
        }
    }

    #[test]
    fn validates_date_shape() {
        assert!(is_date("2026-12-04"));
        for bad in [
            "2026-13-01",
            "2026-00-10",
            "2026-12-32",
            "2026-1-01",
            "20261204",
            "2026/12/04",
        ] {
            assert!(!is_date(bad), "{bad}");
        }
    }

    #[test]
    fn detects_hidden_characters() {
        assert!(!has_hidden_chars("plain text\twith tab\nand newline, café"));
        for bad in [
            "a\rb",
            "a\x1bb",
            "a\x7fb",
            "a\u{85}b",
            "a\u{202e}b",
            "a\u{200b}b",
            "a\u{feff}b",
        ] {
            assert!(has_hidden_chars(bad), "{bad:?}");
        }
        // A TOML escape decodes to the hidden character only after parsing.
        assert!(toml_has_hidden_chars("title = \"a\\u202Eb\""));
        assert!(toml_has_hidden_chars("# a\u{202e}b\ntitle = \"x\""));
        assert!(!toml_has_hidden_chars("title = \"x\""));
    }

    #[test]
    fn database_check_and_escaped_text_share_every_unicode_hidden_range() {
        const EXPECTED: &[(u32, u32)] = &[
            (0x0000, 0x001F),
            (0x007F, 0x009F),
            (0x00AD, 0x00AD),
            (0x034F, 0x034F),
            (0x061C, 0x061C),
            (0x115F, 0x1160),
            (0x17B4, 0x17B5),
            (0x180B, 0x180F),
            (0x1BCA0, 0x1BCA3),
            (0x1D173, 0x1D17A),
            (0x200B, 0x200F),
            (0x2028, 0x202E),
            (0x2060, 0x206F),
            (0x3164, 0x3164),
            (0xFE00, 0xFE0F),
            (0xFEFF, 0xFEFF),
            (0xFFA0, 0xFFA0),
            (0xFFF0, 0xFFF8),
            (0xFFF9, 0xFFFB),
            (0xE0000, 0xE0FFF),
        ];
        let expected = |code: u32| EXPECTED.iter().any(|&(a, b)| (a..=b).contains(&code));
        let mut buf = [0_u8; 4];
        for code in 0..=0x10FFFF {
            let Some(ch) = char::from_u32(code) else {
                continue;
            };
            let text = ch.encode_utf8(&mut buf);
            let allowed = matches!(ch, '\n' | '\t');
            assert_eq!(
                has_hidden_chars(text),
                !allowed && expected(code),
                "U+{code:04X}"
            );
        }
    }

    #[test]
    fn validates_fixture_paths() {
        for ok in [&b"a"[..], b".vscode/tasks.json", b"sub/.envrc", b"f\xff"] {
            assert!(is_valid_fixture_path(ok), "{ok:?}");
        }
        for bad in [
            &b""[..],
            b"/abs",
            b"a//b",
            b"a/",
            b"./a",
            b"a/../b",
            b"a\0b",
        ] {
            assert!(!is_valid_fixture_path(bad), "{bad:?}");
        }
    }
}
