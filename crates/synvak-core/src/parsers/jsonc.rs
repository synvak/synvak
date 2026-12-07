//! Deterministic, zero-float JSON and JSONC parser with X22 duplicate-key tracking.

pub mod lexer;
mod types;

use std::collections::BTreeMap;

use self::lexer::{Lexer, Token, TokenKind};
pub use self::types::{
    DuplicateKey, JsonDocument, JsonEntry, JsonError, JsonErrorKind, JsonMode, JsonNode, JsonValue,
    MAX_JSON_DEPTH, MAX_JSON_NODES, MAX_RECORDED_DUPLICATES, Span,
};

/// Parses `input` in the requested [`JsonMode`], preserving duplicate object keys.
///
/// # Errors
///
/// Returns [`JsonError`] when `input` is invalid UTF-8, violates the selected
/// grammar, or exceeds [`MAX_JSON_DEPTH`].
///
/// # Examples
///
/// ```
/// use synvak_core::parsers::{JsonMode, parse_json};
///
/// # fn main() -> Result<(), synvak_core::parsers::JsonError> {
/// let doc = parse_json(br#"{"a": 1, /* c */ "a": 2,}"#, JsonMode::Jsonc)?;
/// assert_eq!(doc.duplicates.len(), 1);
/// assert_eq!(doc.duplicates[0].key, "a");
/// # Ok(())
/// # }
/// ```
pub fn parse_json(input: &[u8], mode: JsonMode) -> Result<JsonDocument, JsonError> {
    let src = match std::str::from_utf8(input) {
        Ok(s) => s,
        Err(err) => {
            let span = span_of_prefix(&input[..err.valid_up_to()]);
            return Err(JsonError::new(JsonErrorKind::InvalidUtf8, span));
        }
    };
    let mut parser = Parser::new(src, mode)?;
    let root = parser.parse_value(0)?;
    if parser.current.kind != TokenKind::Eof {
        return Err(JsonError::new(
            JsonErrorKind::TrailingTokens,
            parser.current.span,
        ));
    }
    Ok(JsonDocument {
        root,
        duplicates: parser.duplicates,
    })
}

fn span_of_prefix(valid_utf8: &[u8]) -> Span {
    let (mut line, mut column) = (1u32, 1u32);
    if let Ok(text) = std::str::from_utf8(valid_utf8) {
        let mut chars = text.chars().peekable();
        while let Some(ch) = chars.next() {
            if ch == '\n' {
                line = line.saturating_add(1);
                column = 1;
            } else if ch == '\r' {
                if chars.peek() == Some(&'\n') {
                    chars.next();
                }
                line = line.saturating_add(1);
                column = 1;
            } else {
                column = column.saturating_add(1);
            }
        }
    }
    Span { line, column }
}

struct Parser<'a> {
    lexer: Lexer<'a>,
    current: Token,
    mode: JsonMode,
    node_count: usize,
    duplicates: Vec<DuplicateKey>,
}

impl<'a> Parser<'a> {
    fn new(src: &'a str, mode: JsonMode) -> Result<Self, JsonError> {
        let mut lexer = Lexer::new(src, mode);
        let current = lexer.next_token()?;
        Ok(Self {
            lexer,
            current,
            mode,
            node_count: 0,
            duplicates: Vec::new(),
        })
    }

    fn advance(&mut self) -> Result<Token, JsonError> {
        let next = self.lexer.next_token()?;
        Ok(std::mem::replace(&mut self.current, next))
    }

    fn parse_value(&mut self, depth: usize) -> Result<JsonNode, JsonError> {
        let span = self.current.span;
        if self.node_count >= MAX_JSON_NODES {
            return Err(JsonError::new(JsonErrorKind::MaxNodesExceeded, span));
        }
        self.node_count += 1;
        let value = match self.current.kind {
            TokenKind::Null => {
                self.advance()?;
                JsonValue::Null
            }
            TokenKind::True => {
                self.advance()?;
                JsonValue::Bool(true)
            }
            TokenKind::False => {
                self.advance()?;
                JsonValue::Bool(false)
            }
            TokenKind::Int(n) => {
                self.advance()?;
                JsonValue::Int(n)
            }
            TokenKind::Number => {
                self.advance()?;
                JsonValue::Number
            }
            TokenKind::Str(_) => {
                let TokenKind::Str(s) = self.advance()?.kind else {
                    return Err(JsonError::new(JsonErrorKind::UnexpectedToken, span));
                };
                JsonValue::Str(s)
            }
            TokenKind::LBracket => return self.parse_array(depth + 1),
            TokenKind::LBrace => return self.parse_object(depth + 1),
            _ => return Err(JsonError::new(JsonErrorKind::UnexpectedToken, span)),
        };
        Ok(JsonNode { value, span })
    }

    fn parse_array(&mut self, depth: usize) -> Result<JsonNode, JsonError> {
        let start = self.advance()?.span;
        if depth > MAX_JSON_DEPTH {
            return Err(JsonError::new(JsonErrorKind::MaxDepthExceeded, start));
        }
        let mut items = Vec::new();
        if self.current.kind == TokenKind::RBracket {
            self.advance()?;
            return Ok(JsonNode {
                value: JsonValue::Array(items),
                span: start,
            });
        }
        loop {
            items.push(self.parse_value(depth)?);
            if self.consume_separator(TokenKind::RBracket)? {
                break;
            }
        }
        Ok(JsonNode {
            value: JsonValue::Array(items),
            span: start,
        })
    }

    fn parse_object(&mut self, depth: usize) -> Result<JsonNode, JsonError> {
        let start = self.advance()?.span;
        if depth > MAX_JSON_DEPTH {
            return Err(JsonError::new(JsonErrorKind::MaxDepthExceeded, start));
        }
        let mut entries = Vec::new();
        let mut seen: BTreeMap<String, Span> = BTreeMap::new();
        if self.current.kind == TokenKind::RBrace {
            self.advance()?;
            return Ok(JsonNode {
                value: JsonValue::Object(entries),
                span: start,
            });
        }
        loop {
            let key_span = self.current.span;
            let TokenKind::Str(key) = self.advance()?.kind else {
                return Err(JsonError::new(JsonErrorKind::UnexpectedToken, key_span));
            };
            if self.current.kind != TokenKind::Colon {
                return Err(JsonError::new(
                    JsonErrorKind::UnexpectedToken,
                    self.current.span,
                ));
            }
            self.advance()?;
            let value = self.parse_value(depth)?;
            if let Some(&first_span) = seen.get(&key) {
                if self.duplicates.len() < MAX_RECORDED_DUPLICATES {
                    self.duplicates.push(DuplicateKey {
                        key: key.clone(),
                        first_span,
                        duplicate_span: key_span,
                    });
                }
            } else {
                seen.insert(key.clone(), key_span);
            }
            entries.push(JsonEntry {
                key,
                key_span,
                value,
            });
            if self.consume_separator(TokenKind::RBrace)? {
                break;
            }
        }
        Ok(JsonNode {
            value: JsonValue::Object(entries),
            span: start,
        })
    }

    /// Consumes `,` or the closing delimiter; returns `Ok(true)` when closed.
    fn consume_separator(&mut self, closing: TokenKind) -> Result<bool, JsonError> {
        if self.current.kind == closing {
            self.advance()?;
            return Ok(true);
        }
        if self.current.kind == TokenKind::Comma {
            let comma_span = self.advance()?.span;
            if self.current.kind == closing {
                if self.mode == JsonMode::Json {
                    return Err(JsonError::new(JsonErrorKind::TrailingComma, comma_span));
                }
                self.advance()?;
                return Ok(true);
            }
            return Ok(false);
        }
        Err(JsonError::new(
            JsonErrorKind::UnexpectedToken,
            self.current.span,
        ))
    }
}
