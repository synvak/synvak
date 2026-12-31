#![forbid(unsafe_code)]

//! Open database loader, schema types, and lookup primitives for `synvak`.

mod base64;
pub mod canonical;
mod db;
pub mod error;
pub mod fixture;
pub mod hidden;
mod rules;
pub mod schema;
mod to_json;
mod validate;

pub use db::Db;
pub use error::{DbError, InvalidReason};
pub use fixture::Fixture;
pub use schema::Entry;

/// Version of the `db/schema/v1` contract written into `synvak-db.json`.
pub const SCHEMA_VERSION: &str = "1.1";

#[cfg(test)]
mod tests {
    use super::SCHEMA_VERSION;

    #[test]
    fn schema_version_is_v1() {
        assert_eq!(SCHEMA_VERSION, "1.1");
    }
}
