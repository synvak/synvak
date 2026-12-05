//! Strict RFC 4648 base64 decoding for fixture payloads (ADR-0005 §4).
//!
//! Hand-written instead of adding a crate (ADR-0007): fixtures only need
//! decoding, and strictness keeps exactly one valid spelling per byte string.

/// Decodes standard padded base64, rejecting any non-canonical input.
///
/// Returns `None` for a length that is not a multiple of 4, bytes outside the
/// standard alphabet (whitespace and the URL-safe `-_` included), misplaced
/// or excess `=`, and non-zero trailing bits (`Zh==` next to `Zg==`).
pub(crate) fn decode(s: &str) -> Option<Vec<u8>> {
    let bytes = s.as_bytes();
    if !bytes.len().is_multiple_of(4) {
        return None;
    }
    // The length is a multiple of 4, so there is no remainder to handle.
    let (chunks, _) = bytes.as_chunks::<4>();
    let last = chunks.len().saturating_sub(1);
    let mut out = Vec::with_capacity(bytes.len() / 4 * 3);
    for (i, chunk) in chunks.iter().enumerate() {
        let pad = chunk.iter().rev().take_while(|&&b| b == b'=').count();
        if pad > 2 || (pad > 0 && i != last) {
            return None;
        }
        let mut acc: u32 = 0;
        for &b in &chunk[..4 - pad] {
            acc = (acc << 6) | u32::from(value(b)?);
        }
        for _ in 0..pad {
            acc <<= 6;
        }
        let [_, a, b, c] = acc.to_be_bytes();
        let decoded = [a, b, c];
        let keep = 3 - pad;
        // Bits left over after the last kept byte must be zero, otherwise two
        // different strings would decode to the same bytes.
        if decoded[keep..].iter().any(|&x| x != 0) {
            return None;
        }
        out.extend_from_slice(&decoded[..keep]);
    }
    Some(out)
}

fn value(b: u8) -> Option<u8> {
    match b {
        b'A'..=b'Z' => Some(b - b'A'),
        b'a'..=b'z' => Some(b - b'a' + 26),
        b'0'..=b'9' => Some(b - b'0' + 52),
        b'+' => Some(62),
        b'/' => Some(63),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::decode;

    #[test]
    fn decodes_rfc4648_vectors() {
        for (encoded, plain) in [
            ("", ""),
            ("Zg==", "f"),
            ("Zm8=", "fo"),
            ("Zm9v", "foo"),
            ("Zm9vYg==", "foob"),
            ("Zm9vYmE=", "fooba"),
            ("Zm9vYmFy", "foobar"),
        ] {
            assert_eq!(
                decode(encoded).as_deref(),
                Some(plain.as_bytes()),
                "{encoded}"
            );
        }
        assert_eq!(decode("+/8=").as_deref(), Some(&[0xfb, 0xff][..]));
    }

    #[test]
    fn rejects_non_canonical_input() {
        for bad in [
            "Zg", "Zh==", "Zm9=", "Zg=a", "Z===", "Zg==Zg==", "Zm9v\n", " Zm9v", "-_8=", "Zm9v====",
        ] {
            assert_eq!(decode(bad), None, "{bad:?}");
        }
    }
}
