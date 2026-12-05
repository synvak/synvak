//! Rules for one `[[case.files]]` table: path, mode, and content source.

use std::collections::BTreeSet;

use serde::Deserialize;

use super::{FileMode, FixtureFile};
use crate::error::InvalidReason as R;
use crate::rules::is_valid_fixture_path;
use crate::validate::check;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct RawFile {
    path: Option<String>,
    mode: Option<RawMode>,
    content: Option<String>,
    content_file: Option<String>,
    symlink_target: Option<String>,
}

#[derive(Clone, Copy, Deserialize)]
enum RawMode {
    #[serde(rename = "100644")]
    Regular,
    #[serde(rename = "100755")]
    Executable,
}

pub(super) fn convert(
    raw: RawFile,
    read_file: &mut impl FnMut(&str) -> Option<Vec<u8>>,
) -> Result<FixtureFile, R> {
    let path = raw.path.ok_or(R::FixtureBadPath)?.into_bytes();
    check(is_valid_fixture_path(&path), R::FixtureBadPath)?;
    let mode = match raw.mode {
        None | Some(RawMode::Regular) => FileMode::Regular,
        Some(RawMode::Executable) => FileMode::Executable,
    };
    let sources = (raw.content, raw.content_file, raw.symlink_target);
    let (mode, content) = match sources {
        (Some(text), None, None) => (mode, text.into_bytes()),
        (None, Some(name), None) => {
            check(is_content_file_name(&name), R::FixtureBadContentFile)?;
            (mode, read_file(&name).ok_or(R::FixtureBadContentFile)?)
        }
        // A symlink's mode is implied; accepting `mode` too would allow
        // contradictory files such as an "executable symlink".
        (None, None, Some(target)) if raw.mode.is_none() && !target.is_empty() => {
            (FileMode::Symlink, target.into_bytes())
        }
        _ => return Err(R::FixtureBadSource),
    };
    Ok(FixtureFile {
        path,
        mode,
        content,
    })
}

// Only inert extensions: a loose sibling named `package.json`, `.envrc`, or
// `Makefile` could itself trigger a tool in the synvak checkout (ADR-0005).
fn is_content_file_name(name: &str) -> bool {
    let stem = name
        .strip_suffix(".txt")
        .or_else(|| name.strip_suffix(".bin"));
    stem.is_some_and(|s| {
        !s.is_empty()
            && s.bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
    })
}

// A path that is both a file and a directory (`a` and `a/b`) cannot be built
// as a git tree, so it is rejected here instead of in every tree builder.
pub(super) fn check_tree(files: &[FixtureFile]) -> Result<(), R> {
    let mut paths = BTreeSet::new();
    for file in files {
        check(paths.insert(file.path.as_slice()), R::FixtureDuplicatePath)?;
    }
    for file in files {
        for (i, &b) in file.path.iter().enumerate() {
            if b == b'/' {
                check(!paths.contains(&file.path[..i]), R::FixturePathConflict)?;
            }
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::super::tests::{ID, doc, read, reason};
    use super::super::{Expect, FileMode, Fixture, FixtureFile};
    use crate::error::InvalidReason as R;

    fn files(body: &str) -> String {
        doc(&format!("[[case.files]]\n{body}\n"))
    }

    #[test]
    fn parses_every_content_source() {
        let text = doc(concat!(
            "[[case.files]]\npath = \"run.sh\"\nmode = \"100755\"\ncontent = \"echo synvak-fixture\"\n",
            "[[case.files]]\npath = \"a.txt\"\ncontent_file = \"payload.txt\"\n",
            "[[case.files]]\npath = \"link\"\nsymlink_target = \"a.txt\"\n",
        ));
        let fixture = Fixture::from_toml(ID, &text, read).expect("valid fixture");
        assert_eq!(fixture.cases[0].expect, Expect::Match);
        assert_eq!(fixture.cases[1].expect, Expect::NoMatch);
        let file = |path: &[u8], mode, content: &[u8]| FixtureFile {
            path: path.to_vec(),
            mode,
            content: content.to_vec(),
        };
        assert_eq!(
            fixture.cases[0].files,
            vec![
                file(b"run.sh", FileMode::Executable, b"echo synvak-fixture"),
                file(b"a.txt", FileMode::Regular, b"echo synvak-fixture\n"),
                file(b"link", FileMode::Symlink, b"a.txt"),
            ]
        );
    }

    #[test]
    fn validates_paths() {
        assert_eq!(reason(&files("content = \"x\"")), R::FixtureBadPath);
        assert_eq!(
            reason(&files("path = \"../x\"\ncontent = \"x\"")),
            R::FixtureBadPath
        );
    }

    #[test]
    fn rejects_duplicate_and_conflicting_paths() {
        let one = "[[case.files]]\npath = \"a\"\ncontent = \"x\"\n";
        assert_eq!(
            reason(&doc(&format!("{one}{one}"))),
            R::FixtureDuplicatePath
        );
        let nested = "[[case.files]]\npath = \"a/b\"\ncontent = \"x\"\n";
        assert_eq!(
            reason(&doc(&format!("{one}{nested}"))),
            R::FixturePathConflict
        );
    }

    #[test]
    fn requires_exactly_one_content_source() {
        for body in [
            "path = \"a\"",
            "path = \"a\"\ncontent = \"x\"\ncontent_file = \"payload.txt\"",
            "path = \"a\"\nmode = \"100644\"\nsymlink_target = \"b\"",
            "path = \"a\"\nsymlink_target = \"\"",
        ] {
            assert_eq!(reason(&files(body)), R::FixtureBadSource, "{body}");
        }
    }

    #[test]
    fn restricts_content_files_to_inert_names() {
        for name in [
            "package.json",
            "../payload.txt",
            "sub/payload.txt",
            ".txt",
            "missing.txt",
        ] {
            let body = format!("path = \"a\"\ncontent_file = \"{name}\"");
            assert_eq!(reason(&files(&body)), R::FixtureBadContentFile, "{name}");
        }
    }
}
