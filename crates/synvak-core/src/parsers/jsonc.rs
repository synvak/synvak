//! Deterministic, zero-float JSON and JSONC lexer and parser types.

pub mod lexer;
mod types;

pub use self::types::{JsonError, JsonErrorKind, JsonMode, Span};
