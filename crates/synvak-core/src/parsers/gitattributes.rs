//! Linear, bounded `.gitattributes` parser (ADR-0006, ADR-0008).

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

fn parse_pattern(line: &[u8], line_no: u32) -> Result<(bool, Vec<u8>, &[u8]), GitAttributesError> {
    if let Some(after_macro) = line.strip_prefix(b"[attr]") {
        let end = find_ws(after_macro);
        let name = &after_macro[..end];
        if name.is_empty() || name[0] == b'-' || name[0] == b'!' {
            return Err(GitAttributesError::InvalidSyntax { line: line_no });
        }
        return Ok((true, name.to_vec(), &after_macro[end..]));
    }

    if line[0] == b'"' {
        return parse_quoted_pattern(line, line_no);
    }

    let end = find_ws(line);
    Ok((false, line[..end].to_vec(), &line[end..]))
}

fn parse_quoted_pattern(
    line: &[u8],
    line_no: u32,
) -> Result<(bool, Vec<u8>, &[u8]), GitAttributesError> {
    let mut out = Vec::new();
    let mut i = 1usize;
    while i < line.len() {
        match line[i] {
            b'"' => {
                let rest = &line[i + 1..];
                if !rest.is_empty() && !is_attr_ws(rest[0]) {
                    return Err(GitAttributesError::InvalidSyntax { line: line_no });
                }
                return Ok((false, out, rest));
            }
            b'\\' => {
                i += 1;
                if i >= line.len() {
                    return Err(GitAttributesError::InvalidSyntax { line: line_no });
                }
                let (byte, step) = decode_c_escape(&line[i..], line_no)?;
                if byte == 0 {
                    return Err(GitAttributesError::InvalidSyntax { line: line_no });
                }
                out.push(byte);
                i += step;
            }
            b => {
                out.push(b);
                i += 1;
            }
        }
    }
    Err(GitAttributesError::InvalidSyntax { line: line_no })
}

fn decode_c_escape(slice: &[u8], line_no: u32) -> Result<(u8, usize), GitAttributesError> {
    match slice[0] {
        b'a' => Ok((0x07, 1)),
        b'b' => Ok((0x08, 1)),
        b'f' => Ok((0x0C, 1)),
        b'n' => Ok((b'\n', 1)),
        b'r' => Ok((b'\r', 1)),
        b't' => Ok((b'\t', 1)),
        b'v' => Ok((0x0B, 1)),
        b'0'..=b'3' if slice.len() >= 3 && is_octal(slice[1]) && is_octal(slice[2]) => {
            let val = u16::from(slice[0] - b'0') * 64
                + u16::from(slice[1] - b'0') * 8
                + u16::from(slice[2] - b'0');
            let byte = u8::try_from(val)
                .map_err(|_| GitAttributesError::InvalidSyntax { line: line_no })?;
            Ok((byte, 3))
        }
        other => Ok((other, 1)),
    }
}

#[inline]
const fn is_octal(b: u8) -> bool {
    matches!(b, b'0'..=b'7')
}

fn parse_attrs(mut rest: &[u8], line_no: u32) -> Result<Vec<GitAttr>, GitAttributesError> {
    let mut attrs = Vec::new();
    loop {
        rest = trim_leading_ws(rest);
        if rest.is_empty() {
            break;
        }
        if attrs.len() >= MAX_ATTRS_PER_LINE {
            return Err(GitAttributesError::BudgetExceeded { line: line_no });
        }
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
    if let Some(name) = tok.strip_prefix(b"-") {
        return (!name.is_empty()).then(|| GitAttr {
            name: name.to_vec(),
            state: AttrState::Unset,
        });
    }
    if let Some(name) = tok.strip_prefix(b"!") {
        return (!name.is_empty()).then(|| GitAttr {
            name: name.to_vec(),
            state: AttrState::Unspecified,
        });
    }
    if let Some(eq) = tok.iter().position(|&b| b == b'=') {
        let name = &tok[..eq];
        let val = &tok[eq + 1..];
        return (!name.is_empty()).then(|| GitAttr {
            name: name.to_vec(),
            state: AttrState::Value(val.to_vec()),
        });
    }
    (!tok.is_empty()).then(|| GitAttr {
        name: tok.to_vec(),
        state: AttrState::Set,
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
