//! [`TreeStore`] over a real repository, read through gix in isolated mode.
//!
//! Every object is sized from its header before it is read, and gix rejects a
//! loose object whose body is longer than its header declares. Explicit API
//! config overrides disable `refs/replace/` object spoofing and cap delta-base
//! and object-cache allocations regardless of directory ownership (`Trust::Full`).

use std::fmt;
use std::path::Path;

use gix::hash::Kind as HashKind;
use gix::objs::Kind;

mod alternates;
mod commit_time;
mod refs;

use self::alternates::{check_no_alternates, precheck_alternates};

use super::store::{Blob, RawEntry, TreeStore};
use super::tree_parse::parse_tree;
use crate::error::EngineError;

/// Largest tree, commit, or tag object read, in bytes (blobs use the caller's budget).
pub const MAX_OBJECT_BYTES: u64 = 64 * 1024 * 1024;

/// Maximum object cache size permitted for gix regardless of `.git/config` (16 MiB).
const MAX_OBJECT_CACHE_BYTES: u64 = 16 * 1024 * 1024;

/// Most annotated tags peeled in a chain before giving up; git creates one
/// level, so a longer chain is hostile input rather than real history.
pub const MAX_TAG_PEELS: u32 = 8;

/// Object id in a [`GixTreeStore`] (SHA-1 only).
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct GixId(gix::ObjectId);

impl fmt::Debug for GixId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "GixId({})", self.0)
    }
}

/// Lowercase full hexadecimal object id, as reported in `ScopeHeader`.
impl fmt::Display for GixId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.0)
    }
}

/// A [`TreeStore`] reading one on-disk repository.
pub struct GixTreeStore {
    repo: gix::Repository,
}

impl GixTreeStore {
    /// Opens the repository at `path` without reading global, system, or
    /// environment configuration.
    ///
    /// # Errors
    ///
    /// Returns [`EngineError::IoFailure`] if `path` is not a readable repository
    /// or its alternates file cannot be checked,
    /// [`EngineError::Sha256RepoUnsupported`] for a SHA-256 repository, and
    /// [`EngineError::GitAlternatesUnsupported`] if it borrows objects from
    /// another repository through `objects/info/alternates`.
    ///
    /// # Examples
    ///
    /// ```no_run
    /// use synvak_core::git::{GixTreeStore, walk};
    ///
    /// # fn main() -> Result<(), synvak_core::EngineError> {
    /// let store = GixTreeStore::open(std::path::Path::new("repo.git"))?;
    /// let commit = store.parse_id("4b825dc642cb6eb9a060e54bf8d69288fbee4904")?;
    /// let tree = walk(&store, Some(&store.resolve_tree(&commit)?))?;
    /// # Ok(())
    /// # }
    /// ```
    pub fn open(path: &Path) -> Result<Self, EngineError> {
        // Check alternates BEFORE `gix::open_opts` so `gix_odb` never eagerly
        // reads `objects/info/alternates`, probes host directories, or hangs on
        // a FIFO before we fail closed with `GitAlternatesUnsupported`.
        precheck_alternates(path)?;
        // `Options::isolated()` leaves `core.useReplaceRefs=true`, honors
        // repo-local `gitoxide.core.refsNamespace` / `protectWindows`, and
        // omits `allocLimit` under `Trust::Full`. Override explicitly and keep
        // default dynamic object-store slots so repos with >32 packs work.
        let opts = gix::open::Options::isolated().config_overrides([
            String::from("core.useReplaceRefs=false"),
            String::from("gitoxide.core.protectWindows=true"),
            format!("gitoxide.objects.allocLimit={MAX_OBJECT_BYTES}"),
            format!("gitoxide.objects.cacheLimit={MAX_OBJECT_CACHE_BYTES}"),
        ]);
        let mut repo = gix::open_opts(path, opts).map_err(|_| EngineError::IoFailure)?;
        // Never allow repo-local `gitoxide.core.refsNamespace` to redirect refs
        // away from what `git` resolves.
        repo.clear_namespace();
        if repo.object_hash() != HashKind::Sha1 {
            return Err(EngineError::Sha256RepoUnsupported);
        }
        // Defense in depth after `open_opts` resolved the real common objects dir.
        let alternates = repo
            .objects
            .store_ref()
            .path()
            .join("info")
            .join("alternates");
        check_no_alternates(&alternates)?;
        Ok(Self { repo })
    }

    /// Parses a full hexadecimal object id of this repository's hash kind.
    ///
    /// # Errors
    ///
    /// Returns [`EngineError::InvalidGitObject`] if `hex` is not a full SHA-1 id.
    pub fn parse_id(&self, hex: &str) -> Result<GixId, EngineError> {
        let id =
            gix::ObjectId::from_hex(hex.as_bytes()).map_err(|_| EngineError::InvalidGitObject)?;
        if id.kind() != self.repo.object_hash() {
            return Err(EngineError::InvalidGitObject);
        }
        Ok(GixId(id))
    }

    /// Returns the tree of a commit, or `id` itself if it is a tree, after
    /// peeling up to [`MAX_TAG_PEELS`] annotated tags.
    ///
    /// # Errors
    ///
    /// Returns [`EngineError::MissingGitObject`] if `id` or a tag target does
    /// not exist, [`EngineError::InvalidGitObject`] for a blob, a malformed
    /// commit or tag, a tag chain past [`MAX_TAG_PEELS`], or a corrupt object,
    /// [`EngineError::MaxObjectBytesExceeded`] past [`MAX_OBJECT_BYTES`], and
    /// [`EngineError::IoFailure`] if reading fails.
    pub fn resolve_tree(&self, id: &GixId) -> Result<GixId, EngineError> {
        self.resolve_tree_and_time(id).map(|(tree, _)| tree)
    }

    /// Resolves `id` to its tree and, when peeling lands on a commit, the
    /// commit's UTC `committer` timestamp in Unix epoch seconds.
    ///
    /// Direct tree objects and commits with an unparseable `committer` header
    /// return `None` for the timestamp.
    ///
    /// # Errors
    ///
    /// Returns the same errors as [`Self::resolve_tree`].
    pub fn resolve_tree_and_time(&self, id: &GixId) -> Result<(GixId, Option<i64>), EngineError> {
        let mut current = *id;
        for _ in 0..=MAX_TAG_PEELS {
            match self.header(&current)? {
                (Kind::Tree, _) => return Ok((current, None)),
                (Kind::Commit, size) => {
                    let data = self.read_object(&current, Kind::Commit, size, MAX_OBJECT_BYTES)?;
                    let tree = self.first_line_id(&data, b"tree ")?;
                    let time = commit_time::parse_committer_time(&data);
                    return Ok((tree, time));
                }
                (Kind::Tag, size) => {
                    let data = self.read_object(&current, Kind::Tag, size, MAX_OBJECT_BYTES)?;
                    current = self.first_line_id(&data, b"object ")?;
                }
                (Kind::Blob, _) => return Err(EngineError::InvalidGitObject),
            }
        }
        Err(EngineError::InvalidGitObject)
    }

    // A commit starts with "tree <hex>\n" and a tag with "object <hex>\n";
    // nothing past that first line is read.
    fn first_line_id(&self, data: &[u8], prefix: &[u8]) -> Result<GixId, EngineError> {
        let hex_len = self.repo.object_hash().len_in_hex();
        let hex = data
            .strip_prefix(prefix)
            .and_then(|rest| rest.get(..=hex_len))
            .and_then(|line| line.strip_suffix(b"\n"))
            .ok_or(EngineError::InvalidGitObject)?;
        let hex = std::str::from_utf8(hex).map_err(|_| EngineError::InvalidGitObject)?;
        self.parse_id(hex)
    }

    fn header(&self, id: &GixId) -> Result<(Kind, u64), EngineError> {
        let header = self
            .repo
            .try_find_header(id.0)
            .map_err(|e| find_error(&e))?
            .ok_or(EngineError::MissingGitObject)?;
        Ok((header.kind(), header.size()))
    }

    // Callers check the header first, so this never inflates past `max`.
    fn read_object(
        &self,
        id: &GixId,
        kind: Kind,
        size: u64,
        max: u64,
    ) -> Result<Vec<u8>, EngineError> {
        if size > max {
            return Err(EngineError::MaxObjectBytesExceeded);
        }
        let object = self
            .repo
            .try_find_object(id.0)
            .map_err(|e| find_error(&e))?
            .ok_or(EngineError::MissingGitObject)?;
        let len = u64::try_from(object.data.len()).unwrap_or(u64::MAX);
        if object.kind != kind || len != size {
            return Err(EngineError::InvalidGitObject);
        }
        Ok(object.detach().data)
    }
}

// gix classifies its errors: bad zlib data, empty or size-mismatched loose
// objects and most corrupt pack entries are corruption; a malformed loose
// header (unknown kind, unparseable size) is a validation failure. Both come
// from the repository's bytes, which the attacker controls. Unclassified
// errors (plain I/O, a few pack errors such as an unresolved delta base) stay
// I/O failures.
fn find_error(err: &gix::Error) -> EngineError {
    if err.is_resource_exhausted() {
        EngineError::MaxObjectBytesExceeded
    } else if err.is_corrupted() || err.is_validation() {
        EngineError::InvalidGitObject
    } else {
        EngineError::IoFailure
    }
}

impl TreeStore for GixTreeStore {
    type Id = GixId;

    fn tree_size(&self, id: &GixId) -> Result<u64, EngineError> {
        let (kind, size) = self.header(id)?;
        if kind != Kind::Tree {
            return Err(EngineError::InvalidGitObject);
        }
        Ok(size)
    }

    fn read_tree(
        &self,
        id: &GixId,
        max_entries: usize,
    ) -> Result<Vec<RawEntry<GixId>>, EngineError> {
        let (kind, size) = self.header(id)?;
        if kind != Kind::Tree {
            return Err(EngineError::InvalidGitObject);
        }
        let data = self.read_object(id, Kind::Tree, size, MAX_OBJECT_BYTES)?;
        let hash_len = self.repo.object_hash().len_in_bytes();
        parse_tree(&data, hash_len, max_entries)?
            .into_iter()
            .map(|e| {
                let oid =
                    gix::ObjectId::try_from(e.oid).map_err(|_| EngineError::InvalidGitObject)?;
                Ok(RawEntry {
                    name: e.name.to_vec(),
                    mode: e.mode,
                    id: GixId(oid),
                })
            })
            .collect()
    }

    fn blob_size(&self, id: &GixId) -> Result<u64, EngineError> {
        let (kind, size) = self.header(id)?;
        if kind != Kind::Blob {
            return Err(EngineError::InvalidGitObject);
        }
        Ok(size)
    }

    fn read_blob(&self, id: &GixId, max_bytes: u64) -> Result<Blob, EngineError> {
        let (kind, size) = self.header(id)?;
        if kind != Kind::Blob {
            return Err(EngineError::InvalidGitObject);
        }
        if size > max_bytes {
            return Ok(Blob::TooLarge { size });
        }
        self.read_object(id, Kind::Blob, size, max_bytes)
            .map(Blob::Full)
    }
}

#[cfg(test)]
mod tests {
    use std::path::Path;

    use super::{GixTreeStore, MAX_OBJECT_BYTES, MAX_OBJECT_CACHE_BYTES, check_no_alternates};
    use crate::error::EngineError;

    #[test]
    fn alternates_check_fails_closed() {
        let crate_dir = Path::new(env!("CARGO_MANIFEST_DIR"));
        assert_eq!(check_no_alternates(&crate_dir.join("no-such-file")), Ok(()));
        assert_eq!(
            check_no_alternates(&crate_dir.join("Cargo.toml")),
            Err(EngineError::GitAlternatesUnsupported)
        );
        // A regular file used as a directory: unix reports "not a directory",
        // which must not read as "no alternates". Windows reports NotFound.
        if cfg!(unix) {
            assert_eq!(
                check_no_alternates(&crate_dir.join("Cargo.toml").join("alternates")),
                Err(EngineError::IoFailure)
            );
        }
    }

    #[test]
    fn open_enforces_hardened_gix_config_overrides() {
        let repo_root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
        let store = GixTreeStore::open(&repo_root).expect("open workspace repo");
        let cfg = store.repo.config_snapshot();
        assert_eq!(cfg.boolean("core.useReplaceRefs"), Some(false));
        assert_eq!(
            cfg.integer("gitoxide.objects.allocLimit"),
            Some(i64::try_from(MAX_OBJECT_BYTES).expect("i64"))
        );
        assert_eq!(
            cfg.integer("gitoxide.objects.cacheLimit"),
            Some(i64::try_from(MAX_OBJECT_CACHE_BYTES).expect("i64"))
        );
    }
}
