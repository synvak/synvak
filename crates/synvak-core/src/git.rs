//! Git trees read as untrusted data (ADR-0007): a [`TreeStore`] returns raw
//! objects without validating or normalizing them.

mod mem;
mod store;

pub use mem::{MemId, MemTreeStore};
pub use store::{Blob, RawEntry, TreeStore};
