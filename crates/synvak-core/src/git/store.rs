//! Object-level access to git trees, shared by the gix and in-memory stores.

use std::fmt;

use crate::error::EngineError;

pub(crate) const MODE_TREE: u16 = 0o040_000;
pub(crate) const MODE_REGULAR: u16 = 0o100_644;
pub(crate) const MODE_EXECUTABLE: u16 = 0o100_755;
pub(crate) const MODE_SYMLINK: u16 = 0o120_000;
pub(crate) const MODE_GITLINK: u16 = 0o160_000;

/// One entry of a git tree object, exactly as stored.
///
/// Stores never validate or normalize entries: hostile names and modes must
/// reach [`walk`](super::walk), which decides what to report.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RawEntry<Id> {
    /// Raw name bytes (may be empty, contain `/`, or be non-UTF-8).
    pub name: Vec<u8>,
    /// Raw git mode, such as `0o100644`.
    pub mode: u16,
    /// Object id of the entry.
    pub id: Id,
}

/// Blob contents read under a byte budget.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Blob {
    /// The whole blob, within the budget.
    Full(Vec<u8>),
    /// The blob is larger than the budget and was not read.
    TooLarge {
        /// Size declared by the object.
        size: u64,
    },
}

/// Read-only access to the trees and blobs of one repository.
pub trait TreeStore {
    /// Object id type of this store.
    type Id: Clone + Ord + fmt::Debug;

    /// Returns the declared byte size of a tree object without inflating its body.
    ///
    /// # Errors
    ///
    /// Returns [`EngineError::MissingGitObject`] if `id` does not exist and
    /// [`EngineError::InvalidGitObject`] if it is not a tree.
    fn tree_size(&self, id: &Self::Id) -> Result<u64, EngineError>;

    /// Returns the entries of one tree object, one level only, in stored order.
    ///
    /// # Errors
    ///
    /// Returns [`EngineError::MissingGitObject`] if `id` does not exist,
    /// [`EngineError::InvalidGitObject`] if it is not a tree, and
    /// [`EngineError::MaxTreeEntriesExceeded`] if it has more than
    /// `max_entries` entries; nothing past that cap is decoded.
    fn read_tree(
        &self,
        id: &Self::Id,
        max_entries: usize,
    ) -> Result<Vec<RawEntry<Self::Id>>, EngineError>;

    /// Returns the declared byte size of a blob without inflating its body.
    ///
    /// # Errors
    ///
    /// Returns [`EngineError::MissingGitObject`] if `id` does not exist and
    /// [`EngineError::InvalidGitObject`] if it is not a blob.
    fn blob_size(&self, id: &Self::Id) -> Result<u64, EngineError>;

    /// Returns a blob, or its size if it is larger than `max_bytes`.
    ///
    /// # Errors
    ///
    /// Returns [`EngineError::MissingGitObject`] if `id` does not exist and
    /// [`EngineError::InvalidGitObject`] if it is not a blob.
    fn read_blob(&self, id: &Self::Id, max_bytes: u64) -> Result<Blob, EngineError>;
}
