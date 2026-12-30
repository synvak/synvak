//! [`EscapedText`]: the only way untrusted repository text reaches output (X20).

use std::fmt;
use std::fmt::Write as _;

/// Untrusted repository text sanitized for terminal, JSON, and CI log output (X20).
///
/// Renderers accept `EscapedText` exclusively so unescaped repository strings
/// cannot reach `stdout` or forge UIs.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct EscapedText(String);

impl EscapedText {
    /// Escapes untrusted bytes into a terminal- and CI-safe string.
    ///
    /// Invalid UTF-8 sequences are replaced with `U+FFFD` before escaping so
    /// non-UTF-8 git filenames still render deterministically without panicking.
    ///
    /// # Examples
    ///
    /// ```
    /// use synvak_core::EscapedText;
    ///
    /// let safe = EscapedText::from_untrusted(b"\x1b[31m::error::hi");
    /// assert_eq!(safe.as_str(), "\\x1b[31m\\x3a\\x3aerror\\x3a\\x3ahi");
    /// ```
    #[must_use]
    pub fn from_untrusted(bytes: &[u8]) -> Self {
        let lossy = String::from_utf8_lossy(bytes);
        let mut out = String::with_capacity(lossy.len());

        for ch in lossy.chars() {
            if is_dangerous_char(ch) {
                push_escaped_char(&mut out, ch);
            } else {
                out.push(ch);
            }
        }

        Self(neutralize_workflow_commands(&out))
    }

    /// Escapes untrusted bytes and bounds the resulting text to `max_chars` characters.
    ///
    /// Slices oversized inputs before escaping so a multi-megabyte blob cannot
    /// amplify memory or CPU when only a bounded prefix will be retained.
    #[must_use]
    pub fn from_untrusted_bounded(bytes: &[u8], max_chars: usize) -> Self {
        // Every UTF-8 scalar (<= 4 bytes) and every invalid byte sequence
        // (<= 3 bytes) yields at least 1 escaped char. Keeping 16 extra scalar
        // slots covers `::`/`%XX` lookahead and whole-escape boundary checks
        // while staying byte-for-byte identical to escaping the full buffer.
        let prefix_bytes = max_chars.saturating_add(16).saturating_mul(4);
        let slice = if bytes.len() > prefix_bytes {
            &bytes[..prefix_bytes]
        } else {
            bytes
        };
        Self::from_untrusted(slice).bounded(max_chars)
    }

    /// Escapes untrusted bytes into a finding snippet bounded to
    /// [`MAX_SNIPPET_CHARS`](crate::output::MAX_SNIPPET_CHARS).
    pub(crate) fn from_untrusted_snippet(bytes: &[u8]) -> Self {
        Self::from_untrusted_bounded(bytes, crate::output::MAX_SNIPPET_CHARS)
    }

    /// Bounds already-escaped text to `max_chars` characters, ending in `...`
    /// when cut, without ever splitting an escape sequence.
    ///
    /// # Examples
    ///
    /// ```
    /// use synvak_core::EscapedText;
    ///
    /// let long = EscapedText::from_untrusted(b"abcdefghij");
    /// assert_eq!(long.bounded(6).as_str(), "abc...");
    /// ```
    #[must_use]
    pub fn bounded(&self, max_chars: usize) -> Self {
        if self.0.chars().count() <= max_chars {
            return self.clone();
        }
        if max_chars <= 3 {
            return Self(take_whole_escapes(&self.0, max_chars).to_owned());
        }
        let mut truncated = take_whole_escapes(&self.0, max_chars - 3).to_owned();
        truncated.push_str("...");
        Self(truncated)
    }

    /// Returns the escaped string slice.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for EscapedText {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

/// Takes at most `n` chars of escaped text without splitting an escape
/// sequence, so a cut never leaves an ambiguous fragment like `\x1`.
fn take_whole_escapes(escaped: &str, n: usize) -> &str {
    let end = escaped
        .char_indices()
        .nth(n)
        .map_or(escaped.len(), |(i, _)| i);
    // Every `\` in escaped text starts a sequence (a literal backslash is
    // itself `\x5c`), so only the last one before the cut can be split.
    match escaped[..end].rfind('\\') {
        Some(i) if i + escape_len(&escaped[i..]) > end => &escaped[..i],
        _ => &escaped[..end],
    }
}

/// Byte length of the ASCII escape sequence at the start of `rest`:
/// `\u{...}` up to its closing brace, otherwise `\xHH`.
fn escape_len(rest: &str) -> usize {
    if rest.starts_with("\\u{") {
        rest.find('}').map_or(rest.len(), |p| p + 1)
    } else {
        4
    }
}

fn push_escaped_char(out: &mut String, ch: char) {
    let code = ch as u32;
    if code <= 0xFF {
        let _ = write!(out, "\\x{code:02x}");
    } else {
        let _ = write!(out, "\\u{{{code:04x}}}");
    }
}

fn is_dangerous_char(ch: char) -> bool {
    // Backslash is visible, but escaping it keeps a literal `\\x1b` from
    // passing for an escaped ESC.
    ch == '\\' || is_hidden_or_control(ch)
}

/// Whether `ch` is a control, bidi, or invisible character. Shared with the
/// `synvak.toml` validator so both always agree on what a reviewer cannot see.
pub(crate) fn is_hidden_or_control(ch: char) -> bool {
    let code = ch as u32;
    matches!(
        code,
        0x0000..=0x001F // C0 controls (ESC, CR, BS, LF, etc.)
            | 0x007F..=0x009F // DEL and C1 controls (8-bit CSI/OSC 52)
            | 0x00AD // Soft hyphen (Default_Ignorable)
            | 0x034F // Combining grapheme joiner
            | 0x061C // Arabic letter mark (Bidi_Control)
            | 0x115F..=0x1160 // Hangul fillers
            | 0x17B4..=0x17B5 // Khmer vowel inherent
            | 0x180B..=0x180F // Mongolian free variation selectors
            | 0x200B..=0x200F // ZWSP, ZWNJ, ZWJ, LRM, RLM
            | 0x2028..=0x202E // Line/Paragraph sep + Bidi embeddings/overrides
            | 0x2060..=0x206F // Word joiner, invisible ops, Bidi isolates
            | 0x3164 // Hangul filler
            | 0xFE00..=0xFE0F // Variation selectors
            | 0xFEFF // BOM / ZWNBSP
            | 0xFFA0 // Halfwidth Hangul filler
            | 0xFFF0..=0xFFF8 // Unassigned Default_Ignorable code points
            | 0xFFF9..=0xFFFB // Interlinear annotation anchor/separator/terminator
            | 0xE0000..=0xE0FFF // Tag characters (Unicode Tags block)
    )
}

/// Prevents untrusted text from spoofing GitHub Actions workflow commands
/// (`::error::`, `::set-output::`, or URL-encoded line breaks `%0A`/`%0D`/`%25`).
fn neutralize_workflow_commands(input: &str) -> String {
    let bytes = input.as_bytes();
    let mut out = String::with_capacity(input.len());
    let mut i = 0;

    while i < input.len() {
        if bytes[i..].starts_with(b"::") {
            out.push_str("\\x3a\\x3a");
            i += 2;
            continue;
        }
        if bytes[i] == b'%' && i + 2 < bytes.len() {
            let hex = [bytes[i + 1], bytes[i + 2]];
            if hex.eq_ignore_ascii_case(b"0A") || hex.eq_ignore_ascii_case(b"0D") || hex == *b"25" {
                out.push_str("\\x25");
                i += 1;
                continue;
            }
        }
        if let Some(ch) = input[i..].chars().next() {
            out.push(ch);
            i += ch.len_utf8();
        } else {
            break;
        }
    }

    out
}

#[cfg(test)]
mod tests {
    use super::EscapedText;

    #[test]
    fn escapes_c0_del_c1_and_line_separators() {
        let payload = b"a\x1b[31mred\r\x7fb\xc2\x9d52;c;YQ==\xc2\x9c\xe2\x80\xa8c";
        let escaped = EscapedText::from_untrusted(payload);
        assert_eq!(
            escaped.as_str(),
            "a\\x1b[31mred\\x0d\\x7fb\\x9d52;c;YQ==\\x9c\\u{2028}c"
        );
    }

    #[test]
    fn escapes_bidi_and_default_ignorable_controls() {
        let payload = "safe\u{202E}evil\u{200B}\u{2066}x\u{E0041}".as_bytes();
        let escaped = EscapedText::from_untrusted(payload);
        assert_eq!(
            escaped.as_str(),
            "safe\\u{202e}evil\\u{200b}\\u{2066}x\\u{e0041}"
        );
    }

    #[test]
    fn escapes_interlinear_annotation_controls() {
        let payload = "a\u{FFF9}hidden\u{FFFA}b\u{FFFB}\u{FFFC}".as_bytes();
        let escaped = EscapedText::from_untrusted(payload);
        assert_eq!(
            escaped.as_str(),
            "a\\u{fff9}hidden\\u{fffa}b\\u{fffb}\u{FFFC}"
        );
    }

    #[test]
    fn neutralizes_github_workflow_commands() {
        let payload = b"::error::spoofed%0A%0d%25";
        let escaped = EscapedText::from_untrusted(payload);
        assert_eq!(
            escaped.as_str(),
            "\\x3a\\x3aerror\\x3a\\x3aspoofed\\x250A\\x250d\\x2525"
        );
    }

    #[test]
    fn escapes_literal_backslash_to_keep_output_unambiguous() {
        let escaped = EscapedText::from_untrusted(b"\\x1b");
        assert_eq!(escaped.as_str(), "\\x5cx1b");
    }

    #[test]
    fn bounding_never_splits_an_escape_sequence() {
        // ESC escapes to the 4-char `\x1b`; a 7-char bound would cut inside it.
        let hex = EscapedText::from_untrusted_bounded(b"ab\x1bcdef", 7);
        assert_eq!(hex.as_str(), "ab...");

        // U+202E escapes to the 8-char `\u{202e}`; the cut lands inside it.
        let uni = EscapedText::from_untrusted_bounded("a\u{202E}bcdef".as_bytes(), 8);
        assert_eq!(uni.as_str(), "a...");

        // Sequence fully inside the bound is kept.
        let kept = EscapedText::from_untrusted_bounded(b"\x1bcdefgh", 8);
        assert_eq!(kept.as_str(), "\\x1bc...");

        let tiny = EscapedText::from_untrusted_bounded(b"a\x1b", 3);
        assert_eq!(tiny.as_str(), "a");
        for (t, max) in [(&hex, 7), (&uni, 8), (&kept, 8), (&tiny, 3)] {
            assert!(t.as_str().chars().count() <= max);
        }
    }

    #[test]
    fn bounds_long_text_with_ellipsis() {
        let bounded = EscapedText::from_untrusted_bounded(b"abcdefghij", 7);
        assert_eq!(bounded.as_str(), "abcd...");
        assert_eq!(bounded.as_str().chars().count(), 7);
    }

    #[test]
    fn bounded_prefix_slice_matches_full_escape_across_edge_cases() {
        let legacy: &[&[u8]] = &[
            b"::::::::error::tail",
            b"abc%0A%0D%25def",
            "😀😀😀😀😀😀😀😀😀😀😀😀".as_bytes(),
            b"\xff\xfe\xfda\x1b[31m\xe2\x80\xaepayload",
        ];
        let bounds = [0_usize, 1, 3, 4, 7, 12, 32];
        // Production slices only above `(max + 16) * 4` bytes; legacy cases reach 48.
        assert_eq!(
            bounds.map(|max| (max + 16) * 4),
            [64, 68, 76, 80, 92, 112, 192]
        );
        assert_eq!(legacy.iter().map(|bytes| bytes.len()).max(), Some(48));
        let long = |prefix: usize, suffix: &[u8]| {
            let mut bytes = vec![b'a'; prefix];
            bytes.extend_from_slice(suffix);
            bytes
        };
        // max=7 cuts at 92 bytes, ending after the emoji's first byte.
        let straddle = long(91, "😀".as_bytes());
        assert_eq!(straddle.len(), 95);
        assert_eq!(straddle[91..], *"😀".as_bytes());
        let bounded = EscapedText::from_untrusted_bounded(&straddle, 7);
        assert_eq!(bounded.as_str(), "aaaa...");
        assert_eq!(bounded.as_str().chars().count(), 7);
        let (exact_92, past_92) = (long(92, b""), long(93, b""));
        assert_eq!([exact_92.len(), past_92.len()], [92, 93]);
        let mut edge = "😀\x1b[31m".as_bytes().to_vec();
        edge.extend(long(200, b""));
        let edge_out = EscapedText::from_untrusted_bounded(&edge, 7);
        assert_eq!(edge_out.as_str(), "😀...");

        let mut cases: Vec<Vec<u8>> = legacy.iter().map(|bytes| bytes.to_vec()).collect();
        cases.extend([
            straddle,
            exact_92,
            past_92,
            long(91, b"\xff\xfe"),      // invalid UTF-8 split at 92
            long(191, b"\xff\xfe\xfd"), // invalid UTF-8 split at 192
            long(91, b"::tail"),        // `::` split at 92
            long(91, b"%0A%0d%25"),     // `%XX` split at 92
            long(191, b"::tail"),       // `::` split at 192
            long(191, b"%0A%0d%25"),    // `%XX` split at 192
            long(189, "😀".as_bytes()), // multibyte split at 192
            long(200, b""),             // past every cutoff, including max=32
            edge,
        ]);
        for max in bounds {
            let cutoff = (max + 16) * 4;
            assert!(cases.iter().any(|b| b.len() > cutoff), "max={max}");
            for bytes in &cases {
                let sliced = EscapedText::from_untrusted_bounded(bytes, max);
                let full = EscapedText::from_untrusted(bytes).bounded(max);
                assert_eq!(
                    sliced,
                    full,
                    "max={max} len={} bytes={bytes:?}",
                    bytes.len()
                );
                assert!(sliced.as_str().chars().count() <= max, "cap max={max}");
            }
        }
    }
}
