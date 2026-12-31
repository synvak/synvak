//! One hidden-character table shared by database validation and output
//! escaping (ADR-0018 §5, ADR-0009 §3).

/// Inclusive Unicode scalar ranges that are control, bidi, or invisible
/// characters (`Bidi_Control` / `Default_Ignorable_Code_Point`), plus the
/// interlinear annotation controls.
pub const HIDDEN_CHAR_RANGES: &[(u32, u32)] = &[
    (0x0000, 0x001F),   // C0 controls (ESC, CR, BS, LF, etc.)
    (0x007F, 0x009F),   // DEL and C1 controls (8-bit CSI/OSC 52)
    (0x00AD, 0x00AD),   // Soft hyphen (Default_Ignorable)
    (0x034F, 0x034F),   // Combining grapheme joiner
    (0x061C, 0x061C),   // Arabic letter mark (Bidi_Control)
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
    (0xFFF9, 0xFFFB),   // Interlinear annotation anchor/separator/terminator
    (0x1BCA0, 0x1BCA3), // Shorthand format controls
    (0x1D173, 0x1D17A), // Musical symbol format controls
    (0xE0000, 0xE0FFF), // Tag characters (Unicode Tags block)
];

/// Returns `true` if `ch` is a control, bidi, or invisible character that must
/// be rejected in `db/` text and escaped in untrusted output.
///
/// # Examples
///
/// ```
/// use synvak_db::hidden::is_hidden_or_control;
///
/// assert!(is_hidden_or_control('\u{202e}'));
/// assert!(!is_hidden_or_control('a'));
/// ```
#[must_use]
pub fn is_hidden_or_control(ch: char) -> bool {
    let code = ch as u32;
    HIDDEN_CHAR_RANGES
        .iter()
        .any(|&(start, end)| (start..=end).contains(&code))
}

#[cfg(test)]
mod tests {
    use super::{HIDDEN_CHAR_RANGES, is_hidden_or_control};

    #[test]
    fn ranges_are_sorted_disjoint_and_in_unicode_bounds() {
        for pair in HIDDEN_CHAR_RANGES.windows(2) {
            assert!(pair[0].0 <= pair[0].1, "{:?}", pair[0]);
            assert!(
                pair[0].1 < pair[1].0,
                "{:?} overlaps {:?}",
                pair[0],
                pair[1]
            );
        }
        assert!(HIDDEN_CHAR_RANGES.iter().all(|&(_, end)| end <= 0x10FFFF));
    }

    #[test]
    fn checks_representative_hidden_characters() {
        for ch in [
            '\0',
            '\u{9f}',
            '\u{ad}',
            '\u{202e}',
            '\u{1bca0}',
            '\u{e0041}',
        ] {
            assert!(is_hidden_or_control(ch), "{:?}", ch);
        }
        assert!(!is_hidden_or_control('a'));
        assert!(!is_hidden_or_control('é'));
    }
}
