//! Field-level rules shared by entry validation (ADR-0005 §3–4).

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

#[cfg(test)]
mod tests {
    use super::{is_date, is_valid_glob, is_valid_id};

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
}
