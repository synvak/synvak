//! Strict decoder for raw git tree objects.
//!
//! gix's own tree iterator truncates modes wider than 16 bits and maps
//! unknown modes to gitlinks, so two different hostile trees could read the
//! same. This decoder keeps every mode exact or rejects the whole tree.

use crate::error::EngineError;

/// Longest octal mode git writes (`100644`); anything longer is corrupt.
const MAX_MODE_DIGITS: usize = 6;

/// One entry of a decoded tree, borrowing the object data.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct ParsedEntry<'a> {
    pub(crate) name: &'a [u8],
    pub(crate) mode: u16,
    pub(crate) oid: &'a [u8],
}

/// Decodes a tree object body, keeping stored order and duplicate names.
///
/// Names are not validated here: [`walk`](super::walk) reports bad ones.
///
/// # Errors
///
/// Returns [`EngineError::InvalidGitObject`] for a mode that is empty, not
/// octal, longer than six digits, or above `0o177777`, a name without its NUL
/// terminator, or an object id shorter than `hash_len`, and
/// [`EngineError::MaxTreeEntriesExceeded`] once more than `max_entries`
/// entries are present. Decoding stops at that cap, so a tree that is both
/// over the cap and corrupt past it reports the cap.
pub(crate) fn parse_tree(
    mut data: &[u8],
    hash_len: usize,
    max_entries: usize,
) -> Result<Vec<ParsedEntry<'_>>, EngineError> {
    let mut out = Vec::new();
    while !data.is_empty() {
        // Checked before decoding: a 64 MiB tree holds millions of tiny
        // entries, which must not all be allocated just to be rejected.
        if out.len() >= max_entries {
            return Err(EngineError::MaxTreeEntriesExceeded);
        }
        let space = data
            .iter()
            .take(MAX_MODE_DIGITS + 1)
            .position(|&b| b == b' ')
            .ok_or(EngineError::InvalidGitObject)?;
        let mode = parse_mode(&data[..space])?;
        let rest = &data[space + 1..];
        let nul = rest
            .iter()
            .position(|&b| b == 0)
            .ok_or(EngineError::InvalidGitObject)?;
        let (name, rest) = (&rest[..nul], &rest[nul + 1..]);
        if rest.len() < hash_len {
            return Err(EngineError::InvalidGitObject);
        }
        let (oid, rest) = rest.split_at(hash_len);
        out.push(ParsedEntry { name, mode, oid });
        data = rest;
    }
    Ok(out)
}

// Zero padding is accepted (`040000` is a tree, as git reads it); the value
// must fit the 16 bits git modes use.
fn parse_mode(digits: &[u8]) -> Result<u16, EngineError> {
    if digits.is_empty() {
        return Err(EngineError::InvalidGitObject);
    }
    let mut mode: u32 = 0;
    for &b in digits {
        if !(b'0'..=b'7').contains(&b) {
            return Err(EngineError::InvalidGitObject);
        }
        mode = (mode << 3) | u32::from(b - b'0');
    }
    u16::try_from(mode).map_err(|_| EngineError::InvalidGitObject)
}

#[cfg(test)]
mod tests {
    use super::{ParsedEntry, parse_tree};
    use crate::error::EngineError;

    const ID: [u8; 4] = [1, 2, 3, 4];
    const ANY: usize = usize::MAX;

    fn tree(entries: &[(&[u8], &[u8])]) -> Vec<u8> {
        let mut buf = Vec::new();
        for (mode, name) in entries {
            buf.extend_from_slice(mode);
            buf.push(b' ');
            buf.extend_from_slice(name);
            buf.push(0);
            buf.extend_from_slice(&ID);
        }
        buf
    }

    fn modes(data: &[u8]) -> Result<Vec<u16>, EngineError> {
        Ok(parse_tree(data, ID.len(), ANY)?
            .iter()
            .map(|e| e.mode)
            .collect())
    }

    #[test]
    fn keeps_raw_names_order_and_duplicates() {
        let data = tree(&[
            (b"100644", b"z"),
            (b"100644", b""),
            (b"100644", b"z"),
            (b"100755", b"a/\xff"),
        ]);
        let got = parse_tree(&data, ID.len(), ANY).expect("tree");
        let names: Vec<&[u8]> = got.iter().map(|e| e.name).collect();
        assert_eq!(names, [&b"z"[..], b"", b"z", b"a/\xff"]);
        assert_eq!(
            got[3],
            ParsedEntry {
                name: b"a/\xff",
                mode: 0o100_755,
                oid: &ID
            }
        );
        assert_eq!(parse_tree(b"", ID.len(), ANY), Ok(Vec::new()));
    }

    #[test]
    fn reads_modes_exactly() {
        let data = tree(&[
            (b"040000", b"a"),
            (b"40000", b"b"),
            (b"0", b"c"),
            (b"177777", b"d"),
            (b"100664", b"e"),
        ]);
        assert_eq!(
            modes(&data),
            Ok(vec![0o40_000, 0o40_000, 0, 0o177_777, 0o100_664])
        );
    }

    #[test]
    fn rejects_corrupt_modes() {
        for mode in [&b"777777"[..], b"200000", b"0100644", b"10064x", b"", b"-1"] {
            assert_eq!(
                modes(&tree(&[(mode, b"a")])),
                Err(EngineError::InvalidGitObject),
                "{mode:?}"
            );
        }
    }

    #[test]
    fn rejects_truncated_entries() {
        let data = tree(&[(b"100644", b"a")]);
        assert_eq!(
            modes(&data[..data.len() - 1]),
            Err(EngineError::InvalidGitObject)
        );
        assert_eq!(modes(b"100644 no-nul"), Err(EngineError::InvalidGitObject));
        assert_eq!(modes(b"100644"), Err(EngineError::InvalidGitObject));
    }

    #[test]
    fn stops_decoding_at_the_entry_budget() {
        let data = tree(&[(b"100644", b"a"), (b"100644", b"b"), (b"100644", b"c")]);
        assert_eq!(parse_tree(&data, ID.len(), 3).map(|v| v.len()), Ok(3));
        assert_eq!(
            parse_tree(&data, ID.len(), 2),
            Err(EngineError::MaxTreeEntriesExceeded)
        );
        // Garbage after the cap is never decoded, so the cap is what fails;
        // with room for one more entry, the garbage itself is rejected.
        let mut corrupt = data.clone();
        corrupt.extend_from_slice(b"garbage");
        assert_eq!(
            parse_tree(&corrupt, ID.len(), 2),
            Err(EngineError::MaxTreeEntriesExceeded)
        );
        assert_eq!(
            parse_tree(&corrupt, ID.len(), 4),
            Err(EngineError::InvalidGitObject)
        );
        assert_eq!(parse_tree(b"", ID.len(), 0), Ok(Vec::new()));
    }
}
