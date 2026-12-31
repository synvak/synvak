//! One hidden-character table governs both `synvak-db` validation and
//! `EscapedText` (ADR-0018 §5, ADR-0009 §3).

use synvak_core::EscapedText;

const EXPECTED_HIDDEN_RANGES: &[(u32, u32)] = &[
    (0x0000, 0x001F),   // C0 controls
    (0x007F, 0x009F),   // DEL and C1 controls
    (0x00AD, 0x00AD),   // Soft hyphen
    (0x034F, 0x034F),   // Combining grapheme joiner
    (0x061C, 0x061C),   // Arabic letter mark
    (0x115F, 0x1160),   // Hangul fillers
    (0x17B4, 0x17B5),   // Khmer vowel inherent
    (0x180B, 0x180F),   // Mongolian free variation selectors
    (0x200B, 0x200F),   // ZWSP, ZWNJ, ZWJ, LRM, RLM
    (0x2028, 0x202E),   // Line/Paragraph sep + Bidi embeddings/overrides
    (0x2060, 0x206F),   // Word joiner, invisible ops, Bidi isolates
    (0x3164, 0x3164),   // Hangul filler
    (0xFE00, 0xFE0F),   // Variation selectors
    (0xFEFF, 0xFEFF),   // BOM / ZWNBSP
    (0xFFA0, 0xFFA0),   // Halfwidth Hangul filler
    (0xFFF0, 0xFFF8),   // Unassigned Default_Ignorable code points
    (0xFFF9, 0xFFFB),   // Interlinear annotation controls
    (0x1BCA0, 0x1BCA3), // Shorthand format controls
    (0x1D173, 0x1D17A), // Musical symbol format controls
    (0xE0000, 0xE0FFF), // Tag characters
];

fn expected_hidden(code: u32) -> bool {
    EXPECTED_HIDDEN_RANGES
        .iter()
        .any(|&(start, end)| (start..=end).contains(&code))
}

#[test]
fn every_unicode_code_point_uses_the_single_hidden_table() {
    for code in 0..=0x10FFFF {
        let Some(ch) = char::from_u32(code) else {
            continue;
        };
        let expected = expected_hidden(code);
        assert_eq!(
            synvak_db::hidden::is_hidden_or_control(ch),
            expected,
            "table U+{code:04X}"
        );

        let escaped = EscapedText::from_untrusted(ch.to_string().as_bytes());
        let expected_escape = if expected || ch == '\\' {
            if code <= 0xFF {
                format!("\\x{code:02x}")
            } else {
                format!("\\u{{{code:04x}}}")
            }
        } else {
            ch.to_string()
        };
        assert_eq!(escaped.as_str(), expected_escape, "escape U+{code:04X}");
    }
}
