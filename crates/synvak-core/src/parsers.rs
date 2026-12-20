//! Deterministic parsers for structured configuration files.

pub mod gitattributes;
pub mod jsonc;

pub use gitattributes::{
    AttrState, GitAttr, GitAttrRule, GitAttributesDoc, GitAttributesError, MAX_ATTRS_PER_LINE,
    MAX_GITATTRIBUTES_BYTES, MAX_GITATTRIBUTES_RULES, parse_gitattributes,
};
pub use jsonc::{
    DuplicateKey, JsonDocument, JsonEntry, JsonError, JsonErrorKind, JsonMode, JsonNode, JsonValue,
    MAX_JSON_DEPTH, MAX_JSON_NODES, MAX_RECORDED_DUPLICATES, Span, parse_json,
};
