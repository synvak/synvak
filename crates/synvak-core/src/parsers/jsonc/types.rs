//! Dialect, AST, span, duplicate-key, and error types for JSON/JSONC.

use std::error::Error;
use std::fmt;

/// Maximum nesting depth of JSON objects and arrays (ADR-0007 §2).
pub const MAX_JSON_DEPTH: usize = 64;

/// Maximum AST value nodes allowed in a single JSON/JSONC document (ADR-0008 §2).
pub const MAX_JSON_NODES: usize = 250_000;

/// Maximum duplicate object keys retained per document (enough to trigger
/// `MAX_DUPLICATE_KEYS_PER_FILE` overflow without unbounded RAM retention).
pub const MAX_RECORDED_DUPLICATES: usize = 65;

/// Dialect accepted by the JSON/JSONC lexer and parser.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum JsonMode {
    /// Strict RFC 8259 JSON (no comments, no trailing commas, no BOM).
    Json,
    /// VS Code-style JSONC (`//` and `/* */` comments, trailing commas, optional UTF-8 BOM).
    Jsonc,
}

/// 1-based line and column position in a JSON/JSONC document.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct Span {
    /// 1-based line number.
    pub line: u32,
    /// 1-based column number (in Unicode scalar values).
    pub column: u32,
}

/// One key/value pair inside a [`JsonValue::Object`], preserving source order.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct JsonEntry {
    /// Decoded key name.
    pub key: String,
    /// Location of the key token.
    pub key_span: Span,
    /// Parsed value node.
    pub value: JsonNode,
}

/// A parsed JSON value annotated with its starting [`Span`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct JsonNode {
    /// Parsed value.
    pub value: JsonValue,
    /// Location of the value's first token.
    pub span: Span,
}

/// Deterministic JSON value without floating-point types (ADR-0006).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum JsonValue {
    /// `null`.
    Null,
    /// `true` or `false`.
    Bool(bool),
    /// Exact 64-bit signed integer.
    Int(i64),
    /// Valid JSON number that is fractional, uses exponent notation, or overflows `i64`.
    Number,
    /// Decoded UTF-8 string.
    Str(String),
    /// Ordered array elements.
    Array(Vec<JsonNode>),
    /// Ordered key/value entries, preserving duplicate keys for X22 analysis.
    Object(Vec<JsonEntry>),
}

/// A duplicate object key recorded during parsing (X22).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DuplicateKey {
    /// Decoded duplicated key name.
    pub key: String,
    /// Location of the first occurrence in the same object.
    pub first_span: Span,
    /// Location of this duplicate occurrence.
    pub duplicate_span: Span,
}

/// Parsed JSON/JSONC document together with all duplicate keys found.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct JsonDocument {
    /// Root JSON value.
    pub root: JsonNode,
    /// Duplicate object keys in source order.
    pub duplicates: Vec<DuplicateKey>,
}

/// Structured, OS-independent JSON/JSONC error category.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum JsonErrorKind {
    /// Input bytes are not valid UTF-8.
    InvalidUtf8,
    /// Unexpected character or token.
    UnexpectedToken,
    /// String literal reached end of input before its closing quote.
    UnterminatedString,
    /// Block comment reached end of input before `*/`.
    UnterminatedComment,
    /// Invalid string escape sequence, lone surrogate, or unescaped control byte.
    InvalidEscape,
    /// Malformed number literal.
    InvalidNumber,
    /// Trailing comma in strict [`JsonMode::Json`].
    TrailingComma,
    /// Extra tokens after the root value.
    TrailingTokens,
    /// Nesting depth exceeded [`MAX_JSON_DEPTH`].
    MaxDepthExceeded,
    /// Total AST nodes exceeded [`MAX_JSON_NODES`].
    MaxNodesExceeded,
}

/// Deterministic error returned by JSON/JSONC lexing or parsing.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct JsonError {
    /// Error category.
    pub kind: JsonErrorKind,
    /// 1-based location where the error occurred.
    pub span: Span,
}

impl JsonError {
    pub(crate) const fn new(kind: JsonErrorKind, span: Span) -> Self {
        Self { kind, span }
    }
}

impl fmt::Display for JsonError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let msg = match self.kind {
            JsonErrorKind::InvalidUtf8 => "invalid UTF-8 in JSON input",
            JsonErrorKind::UnexpectedToken => "unexpected token in JSON input",
            JsonErrorKind::UnterminatedString => "unterminated JSON string",
            JsonErrorKind::UnterminatedComment => "unterminated JSONC comment",
            JsonErrorKind::InvalidEscape => "invalid escape sequence in JSON string",
            JsonErrorKind::InvalidNumber => "invalid JSON number",
            JsonErrorKind::TrailingComma => "trailing comma not allowed in strict JSON",
            JsonErrorKind::TrailingTokens => "trailing tokens after JSON root value",
            JsonErrorKind::MaxDepthExceeded => "maximum JSON nesting depth exceeded",
            JsonErrorKind::MaxNodesExceeded => "maximum JSON node count exceeded",
        };
        write!(f, "{msg} at {}:{}", self.span.line, self.span.column)
    }
}

impl Error for JsonError {}
