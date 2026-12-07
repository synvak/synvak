//! Deterministic parsers for structured configuration files.

pub mod jsonc;

pub use jsonc::{
    DuplicateKey, JsonDocument, JsonEntry, JsonError, JsonErrorKind, JsonMode, JsonNode, JsonValue,
    MAX_JSON_DEPTH, MAX_JSON_NODES, MAX_RECORDED_DUPLICATES, Span, parse_json,
};
