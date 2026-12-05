//! Deterministic parsers for structured configuration files.

pub mod jsonc;

pub use jsonc::{
    DuplicateKey, JsonDocument, JsonEntry, JsonError, JsonErrorKind, JsonMode, JsonNode, JsonValue,
    MAX_JSON_DEPTH, Span, parse_json,
};
