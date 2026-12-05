//! Deterministic parsers for structured configuration files.

pub mod jsonc;

pub use jsonc::{JsonError, JsonErrorKind, JsonMode, Span};
