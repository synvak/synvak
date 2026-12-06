//! Revision resolution for [`GixTreeStore`]: a full object id or an exact
//! reference name, never rev-parse syntax (`HEAD~1`, short ids, `@{u}`).
//!
//! Names are looked up the way git does for an unqualified name: as given
//! under `refs/`, then `refs/tags/`, `refs/heads/`, `refs/remotes/`, and
//! finally `refs/remotes/<name>/HEAD`; gix implements that order.

use super::{GixId, GixTreeStore};
use crate::error::EngineError;

impl GixTreeStore {
    /// Resolves `rev` to the object it names without peeling it: a full
    /// hexadecimal id is parsed as is, anything else must be an existing
    /// reference such as `HEAD`, `main`, `v1.0`, or `refs/heads/main`, whose
    /// symbolic chain is followed to an object id.
    ///
    /// Pass the result to [`GixTreeStore::resolve_tree`] to reach its tree.
    ///
    /// # Errors
    ///
    /// Returns [`EngineError::UnknownRevision`] if `rev` is neither a full id
    /// nor a valid name of an existing reference, or names an unborn branch;
    /// [`EngineError::InvalidGitObject`] if a reference file is malformed or a
    /// symbolic chain loops; and [`EngineError::IoFailure`] if reading fails.
    ///
    /// # Examples
    ///
    /// ```no_run
    /// use synvak_core::git::GixTreeStore;
    ///
    /// # fn main() -> Result<(), synvak_core::EngineError> {
    /// let store = GixTreeStore::open(std::path::Path::new("repo.git"))?;
    /// let head_tree = store.resolve_tree(&store.resolve_rev("HEAD")?)?;
    /// # Ok(())
    /// # }
    /// ```
    pub fn resolve_rev(&self, rev: &str) -> Result<GixId, EngineError> {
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
