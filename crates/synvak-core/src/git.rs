//! Git trees read as untrusted data (ADR-0007): a [`TreeStore`] returns raw
//! objects and [`walk`] turns them into a sorted list of validated paths.

mod entry;
mod mem;
mod store;
mod symlink;
mod walk;

pub use entry::{EntryKind, MAX_NESTING_DEPTH, SkipReason};
pub use mem::{MemId, MemTreeStore};
pub use store::{Blob, RawEntry, TreeStore};
pub use symlink::{MAX_SYMLINK_HOPS, MAX_TARGET_BYTES, Node, Resolution, TreeIndex};
pub use walk::{MAX_TREE_ENTRIES, Skipped, Walk, WalkEntry, walk};
