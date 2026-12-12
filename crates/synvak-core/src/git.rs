//! Git trees read as untrusted data (ADR-0007): a [`TreeStore`] returns raw
//! objects and [`walk`] turns them into a sorted list of validated paths.

mod entry;
mod gix_store;
mod mem;
mod store;
mod symlink;
mod tree_parse;
mod walk;

pub use entry::{EntryKind, MAX_NESTING_DEPTH, MAX_PATH_BYTES, MAX_SEGMENT_BYTES, SkipReason};
pub use gix_store::{GixId, GixTreeStore, MAX_OBJECT_BYTES, MAX_TAG_PEELS};
pub use mem::{MemId, MemTreeStore};
pub use store::{Blob, RawEntry, TreeStore};
pub(crate) use symlink::ResolveBudget;
pub use symlink::{
    MAX_RESOLVE_STEPS, MAX_SYMLINK_HOPS, MAX_TARGET_BYTES, MAX_TOTAL_SYMLINK_TARGET_BYTES, Node,
    Resolution, TreeIndex,
};
pub use walk::{
    MAX_TOTAL_PATH_BYTES, MAX_TOTAL_TREE_BYTES, MAX_TREE_ENTRIES, Skipped, Walk, WalkEntry, walk,
};
