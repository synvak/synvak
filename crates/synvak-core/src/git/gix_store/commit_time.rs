//! Strict UTC `committer` timestamp extraction from raw git commit headers.

/// Parses the UTC Unix timestamp (seconds) from the `committer` header line of
/// a raw git commit object, stopping strictly at the first blank line so a
/// crafted commit message can never spoof the reference time.
pub(super) fn parse_committer_time(data: &[u8]) -> Option<i64> {
    let header_end = data
        .windows(2)
        .position(|w| w == b"\n\n")
        .unwrap_or(data.len());
    let header = &data[..header_end];
    let line = header
        .split(|&b| b == b'\n')
        .find_map(|l| l.strip_prefix(b"committer "))?;
    let mut parts = line.rsplitn(3, |&b| b == b' ');
    let tz = parts.next()?;
    if !is_valid_tz_offset(tz) {
        return None;
    }
    let secs_bytes = parts.next()?;
    let ident = parts.next()?;
    if !ident.ends_with(b">") || !is_strict_int_bytes(secs_bytes) {
        return None;
    }
    std::str::from_utf8(secs_bytes).ok()?.parse::<i64>().ok()
}

fn is_valid_tz_offset(tz: &[u8]) -> bool {
    if tz.len() != 5 || !matches!(tz[0], b'+' | b'-') || !tz[1..].iter().all(u8::is_ascii_digit) {
        return false;
    }
    let hours = (tz[1] - b'0') * 10 + (tz[2] - b'0');
    let mins = (tz[3] - b'0') * 10 + (tz[4] - b'0');
    hours < 24 && mins < 60
}

fn is_strict_int_bytes(bytes: &[u8]) -> bool {
    let digits = bytes.strip_prefix(b"-").unwrap_or(bytes);
    !digits.is_empty() && digits.iter().all(u8::is_ascii_digit)
}

#[cfg(test)]
mod tests {
    use super::parse_committer_time;

    #[test]
    fn parses_positive_negative_and_ignores_tz_offset() {
        let pos = b"tree abc\ncommitter A <a@b> 1780272000 -0700\n\nmsg\n";
        assert_eq!(parse_committer_time(pos), Some(1_780_272_000));
        let neg = b"tree abc\ncommitter A <a@b> -86400 +0530\n\nmsg\n";
        assert_eq!(parse_committer_time(neg), Some(-86_400));
        let no_body = b"tree abc\ncommitter A <a@b> 42 +0000\n";
        assert_eq!(parse_committer_time(no_body), Some(42));
    }

    #[test]
    fn ignores_body_spoof_and_rejects_malformed_lines() {
        let spoof = b"tree abc\nauthor A <a@b> 0 +0000\n\ncommitter Evil <e@x> 999 +0000\n";
        assert_eq!(parse_committer_time(spoof), None);
        let bad_tz = b"tree abc\ncommitter A <a@b> 100 +9999\n\n";
        assert_eq!(parse_committer_time(bad_tz), None);
        let bad_mins = b"tree abc\ncommitter A <a@b> 100 +0060\n\n";
        assert_eq!(parse_committer_time(bad_mins), None);
        let no_email = b"tree abc\ncommitter Alice 100 +0000\n\n";
        assert_eq!(parse_committer_time(no_email), None);
        let plus_secs = b"tree abc\ncommitter A <a@b> +100 +0000\n\n";
        assert_eq!(parse_committer_time(plus_secs), None);
        let overflow = b"tree abc\ncommitter A <a@b> 99999999999999999999999 +0000\n\n";
        assert_eq!(parse_committer_time(overflow), None);
    }
}
