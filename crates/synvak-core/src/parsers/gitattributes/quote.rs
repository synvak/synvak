//! C-style quoted pattern decoding, mirroring Git's `unquote_c_style`.

use super::{GitAttributesError, is_attr_ws};

/// Outcome of decoding a leading `"`-quoted pattern.
pub(super) enum Quoted<'a> {
    /// Decoded pattern bytes and the remainder of the line after the closing quote.
    Decoded(Vec<u8>, &'a [u8]),
    /// Git's unquoting failed on an invalid escape; the token is used literally.
    Literal,
}

/// Decodes a quoted pattern starting at `line[0] == b'"'`.
///
/// Invalid escapes yield [`Quoted::Literal`] because Git then treats the whole
/// token as an unquoted pattern; a parser that decoded it anyway would disagree
/// with Git about which paths the rule matches.
///
/// # Errors
///
/// Fails closed with `InvalidSyntax` on an unterminated quote, a decoded NUL, or
/// a closing quote that is not followed by whitespace.
pub(super) fn parse_quoted(line: &[u8], line_no: u32) -> Result<Quoted<'_>, GitAttributesError> {
    let err = GitAttributesError::InvalidSyntax { line: line_no };
    let mut out = Vec::new();
    let mut i = 1usize;
    while i < line.len() {
        match line[i] {
            b'"' => {
                let rest = &line[i + 1..];
                if !rest.is_empty() && !is_attr_ws(rest[0]) {
                    return Err(err);
                }
                return Ok(Quoted::Decoded(out, rest));
            }
            b'\\' => {
                i += 1;
                if i >= line.len() {
                    return Err(err);
                }
                let Some((byte, step)) = decode_c_escape(&line[i..]) else {
                    return Ok(Quoted::Literal);
                };
                if byte == 0 {
                    return Err(err);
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
    Err(err)
}

/// Decodes one escape (after the backslash); `None` means Git rejects it.
fn decode_c_escape(slice: &[u8]) -> Option<(u8, usize)> {
    match slice[0] {
        b'a' => Some((0x07, 1)),
        b'b' => Some((0x08, 1)),
        b'f' => Some((0x0C, 1)),
        b'n' => Some((b'\n', 1)),
        b'r' => Some((b'\r', 1)),
        b't' => Some((b'\t', 1)),
        b'v' => Some((0x0B, 1)),
        b'\\' => Some((b'\\', 1)),
        b'"' => Some((b'"', 1)),
        b'0'..=b'3' if slice.len() >= 3 && is_octal(slice[1]) && is_octal(slice[2]) => {
            let val = (slice[0] - b'0') * 64 + (slice[1] - b'0') * 8 + (slice[2] - b'0');
            Some((val, 3))
        }
        _ => None,
    }
}

#[inline]
const fn is_octal(b: u8) -> bool {
    matches!(b, b'0'..=b'7')
}
