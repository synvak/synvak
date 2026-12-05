//! Dialect, span, and structured error types for JSON/JSONC lexing and parsing.

use std::error::Error;
use std::fmt;

/// Dialect accepted by the JSON/JSONC lexer and parser.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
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
    /// Nesting depth exceeded the deterministic limit.
    MaxDepthExceeded,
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
        };
        write!(f, "{msg} at {}:{}", self.span.line, self.span.column)
    }
}

impl Error for JsonError {}
