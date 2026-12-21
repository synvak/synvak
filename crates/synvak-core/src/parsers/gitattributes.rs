//! Linear, bounded `.gitattributes` parser (ADR-0006, ADR-0008).

mod quote;

use quote::{Quoted, parse_quoted};

/// Maximum byte size for a single `.gitattributes` file (256 KiB).
pub const MAX_GITATTRIBUTES_BYTES: u64 = 262_144;

/// Maximum non-comment rules parsed from a single `.gitattributes` file.
pub const MAX_GITATTRIBUTES_RULES: usize = 4_096;

/// Maximum attribute tokens allowed on a single `.gitattributes` line.
pub const MAX_ATTRS_PER_LINE: usize = 128;

/// Attribute state from `gitattributes(5)`.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum AttrState {
    /// `attr` — attribute is set.
    Set,
    /// `-attr` — attribute is unset.
    Unset,
    /// `!attr` — attribute is reset to unspecified.
    Unspecified,
    /// `attr=value` — attribute is set to a string value.
    Value(Vec<u8>),
}

/// One attribute assignment on a `.gitattributes` rule line.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct GitAttr {
    /// Raw attribute name bytes.
    pub name: Vec<u8>,
    /// Assigned state.
    pub state: AttrState,
}

/// One parsed rule or `[attr]` macro definition from `.gitattributes`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GitAttrRule {
    /// 1-based line number in the file.
    pub line: u32,
    /// `true` for `[attr]<macro>` definitions.
    pub is_macro: bool,
    /// Raw pattern (or macro name when `is_macro` is `true`).
    pub pattern: Vec<u8>,
    /// Ordered attribute tokens on this line.
    pub attrs: Vec<GitAttr>,
}

/// Parsed `.gitattributes` document.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GitAttributesDoc {
    /// Rules in source order.
    pub rules: Vec<GitAttrRule>,
}

/// Structured parse failure for `.gitattributes` (never leaks raw strings).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum GitAttributesError {
    /// Input exceeded [`MAX_GITATTRIBUTES_BYTES`].
    TooLarge,
    /// Input exceeded [`MAX_GITATTRIBUTES_RULES`] or [`MAX_ATTRS_PER_LINE`].
    BudgetExceeded {
        /// 1-based line number where the budget was exceeded.
        line: u32,
    },
    /// Malformed syntax (NUL byte, unclosed quote, invalid octal escape, or invalid `[attr]`).
    InvalidSyntax {
        /// 1-based line number of the syntax error.
        line: u32,
    },
}

/// Parses `.gitattributes` bytes in linear time with strict DoS bounds.
///
/// Matches Git's `BLANK " \t\r\n"` token splitting and C-style quoted pattern
/// unescaping (including 3-digit octal escapes) so `\r` or `\052` cannot create
/// parser differentials.
///
/// # Errors
///
/// Returns [`GitAttributesError`] if `input` exceeds size/rule/token budgets,
/// contains NUL bytes (raw or `\000`), or has malformed quoting or `[attr]`.
pub fn parse_gitattributes(input: &[u8]) -> Result<GitAttributesDoc, GitAttributesError> {
    if u64::try_from(input.len()).unwrap_or(u64::MAX) > MAX_GITATTRIBUTES_BYTES {
        return Err(GitAttributesError::TooLarge);
    }

    let body = input.strip_prefix(b"\xEF\xBB\xBF").unwrap_or(input);
    let mut rules = Vec::new();

    for (idx, raw_line) in body.split(|&b| b == b'\n').enumerate() {
        let line_no = u32::try_from(idx.saturating_add(1)).unwrap_or(u32::MAX);
        if raw_line.contains(&0) {
            return Err(GitAttributesError::InvalidSyntax { line: line_no });
        }
        let trimmed = trim_attr_ws(raw_line);
        if trimmed.is_empty() || trimmed[0] == b'#' {
            continue;
        }
        if rules.len() >= MAX_GITATTRIBUTES_RULES {
            return Err(GitAttributesError::BudgetExceeded { line: line_no });
        }

        let (is_macro, pattern, rest) = parse_pattern(trimmed, line_no)?;
        let attrs = parse_attrs(rest, line_no)?;
        rules.push(GitAttrRule {
            line: line_no,
            is_macro,
            pattern,
            attrs,
        });
    }

    Ok(GitAttributesDoc { rules })
}

#[inline]
const fn is_attr_ws(b: u8) -> bool {
    matches!(b, b' ' | b'\t' | b'\r')
}

fn trim_attr_ws(mut s: &[u8]) -> &[u8] {
    while let Some(&first) = s.first() {
        if is_attr_ws(first) {
            s = &s[1..];
        } else {
            break;
        }
    }
    while let Some(&last) = s.last() {
        if is_attr_ws(last) {
            s = &s[..s.len() - 1];
        } else {
            break;
        }
    }
    s
}

/// Blanks Git uses around a macro name (`blank` in attr.c): wider than `is_attr_ws`.
const fn is_name_blank(b: u8) -> bool {
    matches!(b, b' ' | b'\t' | b'\r' | b'\n')
}

/// Git's `attr_name_valid`: non-empty, `[A-Za-z0-9._-]` only, no leading `-`.
fn attr_name_valid(name: &[u8]) -> bool {
    !name.is_empty()
        && name[0] != b'-'
        && name
            .iter()
            .all(|&b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
}

fn parse_pattern(line: &[u8], line_no: u32) -> Result<(bool, Vec<u8>, &[u8]), GitAttributesError> {
    // Decode first: Git tests the `[attr]` prefix on the unquoted pattern.
    let (pattern, rest) = match (line[0] == b'"').then(|| parse_quoted(line, line_no)) {
        Some(Ok(Quoted::Decoded(pat, rest))) => (pat, rest),
        Some(Err(e)) => return Err(e),
        Some(Ok(Quoted::Literal)) | None => {
            let end = find_ws(line);
            (line[..end].to_vec(), &line[end..])
        }
    };
    match pattern.strip_prefix(b"[attr]") {
        Some(tail) => {
            // Git skips leading blanks, then cuts the name at the next blank
            // (`parse_attr_line`); blanks only survive inside quoted patterns.
            let start = tail
                .iter()
                .position(|&b| !is_name_blank(b))
                .unwrap_or(tail.len());
            let tail = &tail[start..];
            let end = tail
                .iter()
                .position(|&b| is_name_blank(b))
                .unwrap_or(tail.len());
            let name = &tail[..end];
            if !attr_name_valid(name) {
                return Err(GitAttributesError::InvalidSyntax { line: line_no });
            }
            Ok((true, name.to_vec(), rest))
        }
        None => Ok((false, pattern, rest)),
    }
}

fn parse_attrs(mut rest: &[u8], line_no: u32) -> Result<Vec<GitAttr>, GitAttributesError> {
    let mut attrs = Vec::new();
    let mut tokens = 0usize;
    loop {
        rest = trim_leading_ws(rest);
        if rest.is_empty() {
            break;
        }
        // Count every token, valid or not, so skipped junk cannot evade the budget.
        if tokens >= MAX_ATTRS_PER_LINE {
            return Err(GitAttributesError::BudgetExceeded { line: line_no });
        }
        tokens += 1;
        let end = find_ws(rest);
        let tok = &rest[..end];
        rest = &rest[end..];
        if let Some(attr) = parse_attr_token(tok) {
            attrs.push(attr);
        }
    }
    Ok(attrs)
}

fn parse_attr_token(tok: &[u8]) -> Option<GitAttr> {
    // Git drops any `=value` after a `-` or `!` prefix, keeping only the name.
    let (body, prefixed) = match tok.split_first() {
        Some((b'-', rest)) => (rest, Some(AttrState::Unset)),
        Some((b'!', rest)) => (rest, Some(AttrState::Unspecified)),
        _ => (tok, None),
    };
    let eq = body.iter().position(|&b| b == b'=');
    let name = &body[..eq.unwrap_or(body.len())];
    if name.is_empty() {
        return None;
    }
    let state = match (prefixed, eq) {
        (Some(state), _) => state,
        (None, Some(eq)) => AttrState::Value(body[eq + 1..].to_vec()),
        (None, None) => AttrState::Set,
    };
    Some(GitAttr {
        name: name.to_vec(),
        state,
    })
}

fn trim_leading_ws(mut s: &[u8]) -> &[u8] {
    while let Some(&first) = s.first() {
        if is_attr_ws(first) {
            s = &s[1..];
        } else {
            break;
        }
    }
    s
}

fn find_ws(s: &[u8]) -> usize {
    s.iter().position(|&b| is_attr_ws(b)).unwrap_or(s.len())
}

#[cfg(test)]
mod tests {
    use super::{
        AttrState, GitAttr, GitAttributesError, MAX_ATTRS_PER_LINE, MAX_GITATTRIBUTES_BYTES,
        MAX_GITATTRIBUTES_RULES, parse_gitattributes,
    };

    #[test]
    fn parses_cr_whitespace_octal_escapes_and_macros() {
        let input = b"\xEF\xBB\xBF\r[attr]mybin -diff\r\r\n\"\\052\" filter=evil\r-diff\n";
        let doc = parse_gitattributes(input).expect("valid");
        assert_eq!(doc.rules.len(), 2);
        assert!(doc.rules[0].is_macro);
        assert_eq!(doc.rules[0].pattern, b"mybin");
        assert_eq!(
            doc.rules[0].attrs,
            vec![GitAttr {
                name: b"diff".to_vec(),
                state: AttrState::Unset,
            }]
        );
        assert_eq!(doc.rules[1].pattern, b"*");
        assert_eq!(doc.rules[1].attrs.len(), 2);
        assert_eq!(doc.rules[1].attrs[0].name, b"filter");
        assert_eq!(doc.rules[1].attrs[1].name, b"diff");
    }

    #[test]
    fn rejects_nul_octal_nul_unclosed_quote_and_budgets() {
        for bad in [
            b"*.rs\0 -diff\n".as_slice(),
            b"\"\\000\" -diff\n".as_slice(),
            b"\"unclosed -diff\n".as_slice(),
            b"[attr] -diff\n".as_slice(),
        ] {
            assert_eq!(
                parse_gitattributes(bad),
                Err(GitAttributesError::InvalidSyntax { line: 1 })
            );
        }

        let too_large = vec![b'a'; usize::try_from(MAX_GITATTRIBUTES_BYTES).unwrap_or(0) + 1];
        assert_eq!(
            parse_gitattributes(&too_large),
            Err(GitAttributesError::TooLarge)
        );
        let many_rules = "*.rs text\n".repeat(MAX_GITATTRIBUTES_RULES + 1);
        assert!(matches!(
            parse_gitattributes(many_rules.as_bytes()),
            Err(GitAttributesError::BudgetExceeded { .. })
        ));
        let many_attrs = format!("*.rs{}\n", " a".repeat(MAX_ATTRS_PER_LINE + 1));
        assert_eq!(
            parse_gitattributes(many_attrs.as_bytes()),
            Err(GitAttributesError::BudgetExceeded { line: 1 })
        );
    }
}
