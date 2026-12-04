#![forbid(unsafe_code)]

//! Open database loader, schema types, and lookup primitives for `synvak`.

pub mod error;
mod rules;
pub mod schema;
mod validate;

pub use error::{DbError, InvalidReason};
pub use schema::Entry;

/// Placeholder schema version constant until `db/schema/v1` is implemented.
pub const SCHEMA_VERSION: &str = "1.0";

#[cfg(test)]
mod tests {
    use super::SCHEMA_VERSION;

    #[test]
    fn schema_version_is_v1() {
        assert_eq!(SCHEMA_VERSION, "1.0");
    }
}
