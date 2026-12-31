//! Revision resolution for [`GixTreeStore`]: a full object id, an exact
//! reference name, and `~N` / `^N` ancestor suffixes (`HEAD~1`, `main^2`).
//!
//! Names are looked up the way git does for an unqualified name: as given
//! under `refs/`, then `refs/tags/`, `refs/heads/`, `refs/remotes/`, and
//! finally `refs/remotes/<name>/HEAD`; gix implements that order.

use gix::objs::Kind;

use super::{GixId, GixTreeStore, MAX_OBJECT_BYTES, MAX_TAG_PEELS};
use crate::error::EngineError;

impl GixTreeStore {
    /// Resolves `rev` to the object it names: a full hexadecimal id is parsed
    /// as is; anything else must be an existing reference such as `HEAD`,
    /// `main`, `v1.0`, or `refs/heads/main`, whose symbolic chain is followed
    /// to an object id. The base may be followed by zero or more `~N` (Nth
    /// first parent, default 1; `N=0` keeps the commit) or `^N` (Nth parent,
    /// default 1) ancestor suffixes; the base is peeled to a commit and its
    /// parents are walked deterministically.
    ///
    /// Pass the result to [`GixTreeStore::resolve_tree`] to reach its tree.
    ///
    /// # Errors
    ///
    /// Returns [`EngineError::UnknownRevision`] if `rev` is neither a full id
    /// nor a valid name of an existing reference, names an unborn branch, has
    /// a malformed suffix, applies a suffix to a non-commit object, or asks
    /// for a missing parent; [`EngineError::InvalidGitObject`] if a reference
    /// file, commit, or tag is malformed or a symbolic chain loops; and
    /// [`EngineError::MaxObjectBytesExceeded`] or [`EngineError::IoFailure`]
    /// if reading an object fails.
    ///
    /// # Examples
    ///
    /// ```no_run
    /// use synvak_core::git::GixTreeStore;
    ///
    /// # fn main() -> Result<(), synvak_core::EngineError> {
    /// let store = GixTreeStore::open(std::path::Path::new("repo.git"))?;
    /// let head_tree = store.resolve_tree(&store.resolve_rev("HEAD~1")?)?;
    /// # Ok(())
    /// # }
    /// ```
    pub fn resolve_rev(&self, rev: &str) -> Result<GixId, EngineError> {
        let (base, suffix) = split_revision(rev);
        let id = self.resolve_base(base)?;
        let steps = parse_steps(suffix)?;
        if steps.is_empty() {
            return Ok(id);
        }
        let mut current = self.peel_to_commit(id)?;
        for (op, count) in steps {
            if count == 0 {
                continue;
            }
            match op {
                b'~' => {
                    for _ in 0..count {
                        current = self.parent_at(current, 1)?;
                    }
                }
                b'^' => current = self.parent_at(current, count)?,
                _ => return Err(EngineError::UnknownRevision),
            }
        }
        Ok(current)
    }

    fn resolve_base(&self, rev: &str) -> Result<GixId, EngineError> {
        let hex_len = self.repo.object_hash().len_in_hex();
        if rev.len() == hex_len && rev.bytes().all(|b| b.is_ascii_hexdigit()) {
            return self.parse_id(rev);
        }
        // Validate the name first so a malformed name from the command line
        // reads as an unknown revision, while validation errors raised later
        // can only come from the repository's own bytes.
        let name: &gix::refs::PartialNameRef =
            rev.try_into().map_err(|_| EngineError::UnknownRevision)?;
        let mut reference = self
            .repo
            .try_find_reference(name)
            .map_err(|e| ref_error(&e))?
            .ok_or(EngineError::UnknownRevision)?;
        let id = reference.follow_to_object().map_err(|e| ref_error(&e))?;
        Ok(GixId(id.detach()))
    }

    fn peel_to_commit(&self, id: GixId) -> Result<GixId, EngineError> {
        let mut current = id;
        for _ in 0..=MAX_TAG_PEELS {
            let (kind, size) = self.header(&current).map_err(missing_is_unknown)?;
            match kind {
                Kind::Commit => return Ok(current),
                Kind::Tag => {
                    let data = self
                        .read_object(&current, Kind::Tag, size, MAX_OBJECT_BYTES)
                        .map_err(missing_is_unknown)?;
                    current = self.first_line_id(&data, b"object ")?;
                }
                Kind::Tree | Kind::Blob => return Err(EngineError::UnknownRevision),
            }
        }
        Err(EngineError::InvalidGitObject)
    }

    fn parent_at(&self, commit: GixId, nth: u64) -> Result<GixId, EngineError> {
        let (kind, size) = self.header(&commit).map_err(missing_is_unknown)?;
        if kind != Kind::Commit {
            return Err(EngineError::UnknownRevision);
        }
        let data = self
            .read_object(&commit, Kind::Commit, size, MAX_OBJECT_BYTES)
            .map_err(missing_is_unknown)?;
        self.first_line_id(&data, b"tree ")?;
        let header_end = data
            .windows(2)
            .position(|w| w == b"\n\n")
            .unwrap_or(data.len());
        let mut seen: u64 = 0;
        for line in data[..header_end].split(|&b| b == b'\n').skip(1) {
            if let Some(hex) = line.strip_prefix(b"parent ") {
                seen += 1;
                let hex = std::str::from_utf8(hex).map_err(|_| EngineError::InvalidGitObject)?;
                let parent = self.parse_id(hex)?;
                if seen == nth {
                    return Ok(parent);
                }
            }
        }
        Err(EngineError::UnknownRevision)
    }
}

fn split_revision(rev: &str) -> (&str, &str) {
    rev.split_at(rev.find(['~', '^']).unwrap_or(rev.len()))
}

fn parse_steps(mut rest: &str) -> Result<Vec<(u8, u64)>, EngineError> {
    let mut steps = Vec::new();
    while !rest.is_empty() {
        let op = match rest.as_bytes()[0] {
            byte @ (b'~' | b'^') => byte,
            _ => return Err(EngineError::UnknownRevision),
        };
        let after = &rest[1..];
        let digits = after.bytes().take_while(|b| b.is_ascii_digit()).count();
        let count = if digits == 0 {
            1
        } else {
            after[..digits]
                .parse::<u64>()
                .map_err(|_| EngineError::UnknownRevision)?
        };
        steps.push((op, count));
        rest = &after[digits..];
    }
    Ok(steps)
}

fn missing_is_unknown(err: EngineError) -> EngineError {
    match err {
        EngineError::MissingGitObject => EngineError::UnknownRevision,
        other => other,
    }
}

// A dangling symbolic ref (an unborn `HEAD`) is "not found": the revision
// names nothing. Malformed ref files and symbolic loops come from the
// repository and are corruption or validation failures; the rest is I/O.
fn ref_error(err: &gix::Error) -> EngineError {
    if err.is_not_found() {
        EngineError::UnknownRevision
    } else if err.is_corrupted() || err.is_validation() {
        EngineError::InvalidGitObject
    } else {
        EngineError::IoFailure
    }
}

#[cfg(test)]
mod tests {
    use std::fs;
    use std::path::PathBuf;

    use gix::objs::{Kind, Write as _};

    use super::GixTreeStore;
    use crate::error::EngineError;

    const SIG: &str = "A <a@example.invalid> 0 +0000";

    struct Repo {
        dir: PathBuf,
        repo: gix::Repository,
    }

    impl Repo {
        fn new(name: &str) -> Self {
            let dir = std::env::temp_dir().join(format!(
                "synvak-core-refs-test-{}-{name}",
                std::process::id()
            ));
            if dir.exists() {
                fs::remove_dir_all(&dir).expect("clean");
            }
            let opts = gix::open::Options::isolated();
            let repo = gix::ThreadSafeRepository::init_opts(
                &dir,
                gix::create::Kind::Bare,
                gix::create::Options::default(),
                opts,
            )
            .expect("init")
            .to_thread_local();
            Self { dir, repo }
        }

        fn commit(&self, tree: gix::ObjectId, parents: &[gix::ObjectId]) -> gix::ObjectId {
            let parents: String = parents.iter().map(|p| format!("parent {p}\n")).collect();
            let body = format!("tree {tree}\n{parents}author {SIG}\ncommitter {SIG}\n\nc\n");
            self.repo
                .objects
                .write_buf(Kind::Commit, body.as_bytes())
                .expect("commit")
        }

        fn write_ref(&self, name: &str, content: &str) {
            let path = self.dir.join(name);
            fs::create_dir_all(path.parent().expect("parent")).expect("dirs");
            fs::write(path, content).expect("ref");
        }
    }

    impl Drop for Repo {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.dir);
        }
    }

    fn assert_rev(store: &GixTreeStore, rev: &str, expected: gix::ObjectId) {
        assert_eq!(
            store.resolve_rev(rev).map(|id| id.to_string()),
            Ok(expected.to_string()),
            "{rev}"
        );
    }

    fn assert_unknown(store: &GixTreeStore, rev: &str) {
        assert_eq!(
            store.resolve_rev(rev),
            Err(EngineError::UnknownRevision),
            "{rev}"
        );
    }

    #[test]
    fn resolves_linear_and_branch_ancestor_suffixes() {
        let repo = Repo::new("linear");
        let tree = repo.repo.objects.write_buf(Kind::Tree, b"").expect("tree");
        let root = repo.commit(tree, &[]);
        let middle = repo.commit(tree, &[root]);
        let head = repo.commit(tree, &[middle]);
        repo.write_ref("refs/heads/main", &format!("{head}\n"));
        repo.write_ref("HEAD", "ref: refs/heads/main\n");
        let store = GixTreeStore::open(&repo.dir).expect("open");

        for (rev, expected) in [
            ("HEAD", head),
            ("HEAD~0", head),
            ("HEAD~", middle),
            ("HEAD~1", middle),
            ("HEAD^", middle),
            ("main~1", middle),
        ] {
            assert_rev(&store, rev, expected);
        }
        for rev in ["HEAD~3", "HEAD~2^", "HEAD^2"] {
            assert_unknown(&store, rev);
        }
    }

    #[test]
    fn resolves_merge_parent_chain() {
        let repo = Repo::new("merge");
        let tree = repo.repo.objects.write_buf(Kind::Tree, b"").expect("tree");
        let root = repo.commit(tree, &[]);
        let first = repo.commit(tree, &[root]);
        let second = repo.commit(tree, &[root]);
        let merge = repo.commit(tree, &[first, second]);
        repo.write_ref("refs/heads/main", &format!("{merge}\n"));
        repo.write_ref("HEAD", "ref: refs/heads/main\n");
        let store = GixTreeStore::open(&repo.dir).expect("open");

        for (rev, expected) in [
            ("HEAD^1", first),
            ("HEAD^2", second),
            ("HEAD~1", first),
            ("HEAD^2~1", root),
        ] {
            assert_rev(&store, rev, expected);
        }
    }

    #[test]
    fn root_parent_missing_and_malformed_suffixes_are_unknown() {
        let repo = Repo::new("root");
        let tree = repo.repo.objects.write_buf(Kind::Tree, b"").expect("tree");
        let root = repo.commit(tree, &[]);
        repo.write_ref("refs/heads/main", &format!("{root}\n"));
        repo.write_ref("HEAD", "ref: refs/heads/main\n");
        let store = GixTreeStore::open(&repo.dir).expect("open");

        assert_rev(&store, "HEAD~0", root);
        for rev in ["HEAD~1", "HEAD^", "main~1", "~1", "^", "HEAD^2"] {
            assert_unknown(&store, rev);
        }
        for rev in ["HEAD~x", "HEAD^x", "HEAD~1x", "HEAD~+1", "HEAD~-1"] {
            assert_unknown(&store, rev);
        }
    }

    #[test]
    fn non_commit_objects_tags_and_hostile_refs_map_consistently() {
        let repo = Repo::new("objects");
        let tree = repo.repo.objects.write_buf(Kind::Tree, b"").expect("tree");
        let blob = repo.repo.objects.write_buf(Kind::Blob, b"x").expect("blob");
        let root = repo.commit(tree, &[]);
        let child = repo.commit(tree, &[root]);
        let tag_body = format!("object {child}\ntype commit\ntag v1\ntagger {SIG}\n\nt\n");
        let tag = repo
            .repo
            .objects
            .write_buf(Kind::Tag, tag_body.as_bytes())
            .expect("tag");
        repo.write_ref("refs/heads/main", &format!("{child}\n"));
        repo.write_ref("refs/tags/v1", &format!("{tag}\n"));
        repo.write_ref("refs/heads/a", "ref: refs/heads/b\n");
        repo.write_ref("refs/heads/b", "ref: refs/heads/a\n");
        repo.write_ref("HEAD", "ref: refs/heads/main\n");
        let store = GixTreeStore::open(&repo.dir).expect("open");

        assert_rev(&store, "v1~1", root);
        assert_unknown(&store, &format!("{tree}~0"));
        assert_unknown(&store, &format!("{blob}^"));
        assert_unknown(&store, &format!("{}~1", "1".repeat(40)));
        assert_unknown(&store, "nope~1");
        assert_eq!(store.resolve_rev("a~1"), Err(EngineError::InvalidGitObject));
    }
}
