//! Inert virtual-tree fixtures in `db/fixtures/<id>/fixture.toml` (ADR-0005 §4).
//!
//! Files are described as data so the repository never holds a live autorun
//! config; tests build git trees from them instead (ADR-0007).

mod file;

use std::collections::BTreeSet;

use serde::Deserialize;

use crate::error::{DbError, InvalidReason as R};
use crate::rules::toml_has_hidden_chars;
use crate::validate::{check, parse_toml};

/// A parsed and validated fixture file.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Fixture {
    /// Cases in declared order.
    pub cases: Vec<Case>,
}

/// One virtual tree (or `base`/`head` diff pair) and whether the entry must match it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Case {
    /// Case name (`[a-z0-9-]+`), unique within the fixture.
    pub name: String,
    /// Expected outcome for the entry.
    pub expect: Expect,
    /// Optional base tree files for diff fixtures (`None` for single-tree audit cases).
    pub base: Option<Vec<FixtureFile>>,
    /// Files of the target (`head`) tree in declared order.
    pub files: Vec<FixtureFile>,
}

/// Expected outcome of a fixture case.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Expect {
    /// The entry must match this tree.
    Match,
    /// The entry must not match this tree.
    NoMatch,
}

/// One file of a virtual tree.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FixtureFile {
    /// Raw relative path bytes, `/`-separated (may be non-UTF-8).
    pub path: Vec<u8>,
    /// Git file mode.
    pub mode: FileMode,
    /// File bytes, or the link target for [`FileMode::Symlink`] (as git stores it).
    pub content: Vec<u8>,
}

/// Git file mode of a fixture file.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FileMode {
    /// `100644`.
    Regular,
    /// `100755`.
    Executable,
    /// `120000`.
    Symlink,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawFixture {
    case: Vec<RawCase>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawCase {
    name: String,
    expect: Expect,
    files: Option<Vec<file::RawFile>>,
    base: Option<Vec<file::RawFile>>,
    head: Option<Vec<file::RawFile>>,
}

impl Fixture {
    /// Parses and validates the `fixture.toml` of entry `id`.
    ///
    /// `read_file` returns the bytes of a `content_file` sibling, so this
    /// crate never touches the disk and tests can serve files from memory.
    ///
    /// # Errors
    ///
    /// Returns [`DbError::Parse`] for malformed TOML or unknown fields, and
    /// [`DbError::Invalid`] (with `id`) when a fixture rule is violated.
    ///
    /// # Examples
    ///
    /// ```
    /// use synvak_db::Fixture;
    ///
    /// # fn main() -> Result<(), synvak_db::DbError> {
    /// let text = r#"
    /// [[case]]
    /// name = "hit"
    /// expect = "match"
    /// [[case.files]]
    /// path = "a.txt"
    /// content = "echo synvak-fixture"
    ///
    /// [[case]]
    /// name = "miss"
    /// expect = "no_match"
    /// files = []
    /// "#;
    /// let fixture = Fixture::from_toml("ide.vscode.example", text, |_| None)?;
    /// assert_eq!(fixture.cases.len(), 2);
    /// # Ok(())
    /// # }
    /// ```
    pub fn from_toml(
        id: &str,
        text: &str,
        mut read_file: impl FnMut(&str) -> Option<Vec<u8>>,
    ) -> Result<Self, DbError> {
        let raw: RawFixture = parse_toml(text).map_err(|e| match e {
            DbError::Parse { message } => DbError::Parse {
                message: format!("fixtures/{id}/fixture.toml: {message}"),
            },
            other => other,
        })?;
        check(!toml_has_hidden_chars(text), R::HiddenCharacter)
            .and_then(|()| convert(raw, &mut read_file))
            .map_err(|reason| DbError::Invalid {
                id: id.to_owned(),
                reason,
            })
    }
}

fn convert(
    raw: RawFixture,
    read_file: &mut impl FnMut(&str) -> Option<Vec<u8>>,
) -> Result<Fixture, R> {
    let has = |expect| raw.case.iter().any(|c| c.expect == expect);
    check(has(Expect::Match), R::FixtureNoPositive)?;
    check(has(Expect::NoMatch), R::FixtureNoNegative)?;
    let mut names = BTreeSet::new();
    let mut cases = Vec::with_capacity(raw.case.len());
    for case in raw.case {
        check(is_case_name(&case.name), R::FixtureBadCaseName)?;
        check(names.insert(case.name.clone()), R::FixtureDuplicateCase)?;
        let (raw_base, raw_files) = match (case.files, case.base, case.head) {
            (Some(files), None, None) => (None, files),
            (None, Some(base), Some(head)) => (Some(base), head),
            _ => return Err(R::FixtureBadTrees),
        };
        // Every entry needs at least one path to exist, so an empty `match`
        // tree is a fixture bug that would only surface later as a test failure.
        check(
            case.expect == Expect::NoMatch || !raw_files.is_empty(),
            R::FixtureEmptyMatch,
        )?;
        let base = raw_base
            .map(|b| {
                let converted = b
                    .into_iter()
                    .map(|f| file::convert(f, read_file))
                    .collect::<Result<Vec<_>, _>>()?;
                file::check_tree(&converted)?;
                Ok::<_, R>(converted)
            })
            .transpose()?;
        let files = raw_files
            .into_iter()
            .map(|f| file::convert(f, read_file))
            .collect::<Result<Vec<_>, _>>()?;
        file::check_tree(&files)?;
        cases.push(Case {
            name: case.name,
            expect: case.expect,
            base,
            files,
        });
    }
    Ok(Fixture { cases })
}

fn is_case_name(name: &str) -> bool {
    !name.is_empty()
        && name
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
}

#[cfg(test)]
pub(crate) mod tests {
    use super::Fixture;
    use crate::error::{DbError, InvalidReason as R};

    pub(crate) const ID: &str = "ide.vscode.example";

    pub(crate) fn read(name: &str) -> Option<Vec<u8>> {
        (name == "payload.txt").then(|| b"echo synvak-fixture\n".to_vec())
    }

    /// A `match` case with `files`, followed by an empty `no_match` case.
    pub(crate) fn doc(files: &str) -> String {
        format!(
            "[[case]]\nname = \"hit\"\nexpect = \"match\"\n{files}\n\
             [[case]]\nname = \"miss\"\nexpect = \"no_match\"\nfiles = []\n"
        )
    }

    pub(crate) fn reason(text: &str) -> R {
        match Fixture::from_toml(ID, text, read) {
            Err(DbError::Invalid { reason, .. }) => reason,
            other => panic!("expected DbError::Invalid, got {other:?}"),
        }
    }

    const ONE_FILE: &str = "[[case.files]]\npath = \"a\"\ncontent = \"x\"\n";

    #[test]
    fn requires_positive_and_negative_cases() {
        let only_miss = "[[case]]\nname = \"miss\"\nexpect = \"no_match\"\nfiles = []\n";
        assert_eq!(reason(only_miss), R::FixtureNoPositive);
        let only_hit = format!("[[case]]\nname = \"hit\"\nexpect = \"match\"\n{ONE_FILE}");
        assert_eq!(reason(&only_hit), R::FixtureNoNegative);
        assert_eq!(reason("case = []\n"), R::FixtureNoPositive);
    }

    #[test]
    fn rejects_empty_match_case() {
        assert_eq!(reason(&doc("files = []")), R::FixtureEmptyMatch);
    }

    #[test]
    fn validates_case_names() {
        let upper = doc(ONE_FILE).replace("name = \"hit\"", "name = \"Hit\"");
        assert_eq!(reason(&upper), R::FixtureBadCaseName);
        let dup = doc(ONE_FILE).replace("name = \"miss\"", "name = \"hit\"");
        assert_eq!(reason(&dup), R::FixtureDuplicateCase);
    }

    #[test]
    fn rejects_hidden_characters_and_unknown_fields() {
        let bidi = doc("[[case.files]]\npath = \"a\"\ncontent = \"x\u{202e}y\"\n");
        assert_eq!(reason(&bidi), R::HiddenCharacter);

        let mixed = doc(ONE_FILE).replace("expect = \"match\"", "expect = \"match\"\nbase = []");
        assert_eq!(reason(&mixed), R::FixtureBadTrees);

        let unknown = doc(ONE_FILE).replace(
            "expect = \"match\"",
            "expect = \"match\"\nunknown_field = []",
        );
        match Fixture::from_toml(ID, &unknown, read) {
            Err(DbError::Parse { message }) => assert!(
                message.starts_with("fixtures/ide.vscode.example/fixture.toml: line "),
                "{message}"
            ),
            other => panic!("expected DbError::Parse, got {other:?}"),
        }
    }
}
