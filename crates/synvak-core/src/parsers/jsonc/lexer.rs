//! Deterministic, zero-float lexer for strict RFC 8259 JSON and VS Code-style JSONC.

use super::{JsonError, JsonErrorKind, JsonMode, Span};

/// Lexical token emitted by [`Lexer`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum TokenKind {
    /// `{`.
    LBrace,
    /// `}`.
    RBrace,
    /// `[`.
    LBracket,
    /// `]`.
    RBracket,
    /// `:`.
    Colon,
    /// `,`.
    Comma,
    /// `null`.
    Null,
    /// `true`.
    True,
    /// `false`.
    False,
    /// Decoded UTF-8 string literal.
    Str(String),
    /// Exact 64-bit signed integer.
    Int(i64),
    /// Valid JSON number that is fractional, has an exponent, or overflows `i64`.
    Number,
    /// End of input.
    Eof,
}

/// One token together with its starting 1-based [`Span`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Token {
    /// Token payload.
    pub kind: TokenKind,
    /// 1-based starting location.
    pub span: Span,
}

/// Streaming lexer over UTF-8 JSON or JSONC text.
pub struct Lexer<'a> {
    src: &'a str,
    bytes: &'a [u8],
    pos: usize,
    line: u32,
    column: u32,
    mode: JsonMode,
}

impl<'a> Lexer<'a> {
    /// Creates a lexer for `src` in the selected [`JsonMode`].
    ///
    /// # Examples
    ///
    /// ```
    /// use synvak_core::parsers::JsonMode;
    /// use synvak_core::parsers::jsonc::lexer::{Lexer, TokenKind};
    ///
    /// # fn main() -> Result<(), synvak_core::parsers::JsonError> {
    /// let mut lex = Lexer::new("// note\n42", JsonMode::Jsonc);
    /// assert_eq!(lex.next_token()?.kind, TokenKind::Int(42));
    /// assert_eq!(lex.next_token()?.kind, TokenKind::Eof);
    /// # Ok(())
    /// # }
    /// ```
    #[must_use]
    pub fn new(src: &'a str, mode: JsonMode) -> Self {
        let mut lexer = Self {
            src,
            bytes: src.as_bytes(),
            pos: 0,
            line: 1,
            column: 1,
            mode,
        };
        // VS Code's JSONC parser strips a leading UTF-8 BOM; strict JSON does not.
        if mode == JsonMode::Jsonc && src.starts_with('\u{FEFF}') {
            lexer.pos = '\u{FEFF}'.len_utf8();
            lexer.column = 2;
        }
        lexer
    }

    /// Reads the next token, skipping whitespace and (in JSONC mode) comments.
    ///
    /// # Errors
    ///
    /// Returns [`JsonError`] on unexpected characters, malformed strings or
    /// numbers, or unterminated block comments.
    pub fn next_token(&mut self) -> Result<Token, JsonError> {
        self.skip_ws_and_comments()?;
        let span = self.span();
        let Some(b) = self.peek() else {
            return Ok(Token {
                kind: TokenKind::Eof,
                span,
            });
        };
        let kind = match b {
            b'{' => self.single(TokenKind::LBrace),
            b'}' => self.single(TokenKind::RBrace),
            b'[' => self.single(TokenKind::LBracket),
            b']' => self.single(TokenKind::RBracket),
            b':' => self.single(TokenKind::Colon),
            b',' => self.single(TokenKind::Comma),
            b'"' => TokenKind::Str(self.lex_string(span)?),
            b'-' | b'0'..=b'9' => self.lex_number(span)?,
            b't' => self.lex_keyword(b"true", TokenKind::True, span)?,
            b'f' => self.lex_keyword(b"false", TokenKind::False, span)?,
            b'n' => self.lex_keyword(b"null", TokenKind::Null, span)?,
            _ => return Err(JsonError::new(JsonErrorKind::UnexpectedToken, span)),
        };
        Ok(Token { kind, span })
    }

    fn span(&self) -> Span {
        Span {
            line: self.line,
            column: self.column,
        }
    }

    fn peek(&self) -> Option<u8> {
        self.bytes.get(self.pos).copied()
    }

    fn peek_at(&self, offset: usize) -> Option<u8> {
        self.bytes.get(self.pos + offset).copied()
    }

    fn advance_ascii(&mut self, n: usize) {
        self.pos += n;
        self.column = self.column.saturating_add(n as u32);
    }

    fn single(&mut self, kind: TokenKind) -> TokenKind {
        self.advance_ascii(1);
        kind
    }

    fn at_unicode_line_break(&self) -> bool {
        matches!(
            self.bytes.get(self.pos..),
            Some([0xE2, 0x80, 0xA8 | 0xA9, ..])
        )
    }

    fn bump_char(&mut self) -> Option<char> {
        let ch = self.src[self.pos..].chars().next()?;
        self.pos += ch.len_utf8();
        if ch == '\n' || (self.mode == JsonMode::Jsonc && matches!(ch, '\u{2028}' | '\u{2029}')) {
            self.line = self.line.saturating_add(1);
            self.column = 1;
        } else if ch == '\r' {
            if self.peek() == Some(b'\n') {
                self.pos += 1;
            }
            self.line = self.line.saturating_add(1);
            self.column = 1;
        } else {
            self.column = self.column.saturating_add(1);
        }
        Some(ch)
    }

    fn skip_ws_and_comments(&mut self) -> Result<(), JsonError> {
        loop {
            while matches!(self.peek(), Some(b' ' | b'\t' | b'\n' | b'\r'))
                || (self.mode == JsonMode::Jsonc && self.at_unicode_line_break())
            {
                self.bump_char();
            }
            if self.mode != JsonMode::Jsonc || self.peek() != Some(b'/') {
                return Ok(());
            }
            match self.peek_at(1) {
                Some(b'/') => {
                    self.advance_ascii(2);
                    // VS Code's JSONC scanner terminates `//` on U+2028/U+2029 too.
                    while !matches!(self.peek(), None | Some(b'\n' | b'\r'))
                        && !self.at_unicode_line_break()
                    {
                        self.bump_char();
                    }
                }
                Some(b'*') => self.skip_block_comment()?,
                _ => return Ok(()),
            }
        }
    }

    fn skip_block_comment(&mut self) -> Result<(), JsonError> {
        let start = self.span();
        self.advance_ascii(2);
        while self.pos < self.bytes.len() {
            if self.peek() == Some(b'*') && self.peek_at(1) == Some(b'/') {
                self.advance_ascii(2);
                return Ok(());
            }
            self.bump_char();
        }
        Err(JsonError::new(JsonErrorKind::UnterminatedComment, start))
    }

    fn lex_keyword(
        &mut self,
        expected: &[u8],
        kind: TokenKind,
        span: Span,
    ) -> Result<TokenKind, JsonError> {
        if self.bytes[self.pos..].starts_with(expected) {
            self.advance_ascii(expected.len());
            Ok(kind)
        } else {
            Err(JsonError::new(JsonErrorKind::UnexpectedToken, span))
        }
    }

    fn lex_string(&mut self, start: Span) -> Result<String, JsonError> {
        self.advance_ascii(1);
        let mut out = String::new();
        loop {
            let ch_span = self.span();
            let Some(ch) = self.bump_char() else {
                break;
            };
            match ch {
                '"' => return Ok(out),
                '\\' => out.push(self.lex_escape()?),
                c if (c as u32) < 0x20 => {
                    return Err(JsonError::new(JsonErrorKind::InvalidEscape, ch_span));
                }
                c => out.push(c),
            }
        }
        Err(JsonError::new(JsonErrorKind::UnterminatedString, start))
    }

    fn lex_escape(&mut self) -> Result<char, JsonError> {
        let esc_span = self.span();
        let Some(ch) = self.bump_char() else {
            return Err(JsonError::new(JsonErrorKind::UnterminatedString, esc_span));
        };
        match ch {
            '"' => Ok('"'),
            '\\' => Ok('\\'),
            '/' => Ok('/'),
            'b' => Ok('\u{0008}'),
            'f' => Ok('\u{000C}'),
            'n' => Ok('\n'),
            'r' => Ok('\r'),
            't' => Ok('\t'),
            'u' => self.lex_unicode_escape(esc_span),
            _ => Err(JsonError::new(JsonErrorKind::InvalidEscape, esc_span)),
        }
    }

    fn lex_unicode_escape(&mut self, esc_span: Span) -> Result<char, JsonError> {
        let first = self.read_hex4(esc_span)?;
        if (0xD800..=0xDBFF).contains(&first) {
            if self.peek() != Some(b'\\') || self.peek_at(1) != Some(b'u') {
                return Err(JsonError::new(JsonErrorKind::InvalidEscape, esc_span));
            }
            self.advance_ascii(2);
            let second = self.read_hex4(esc_span)?;
            if !(0xDC00..=0xDFFF).contains(&second) {
                return Err(JsonError::new(JsonErrorKind::InvalidEscape, esc_span));
            }
            let cp = 0x10000 + ((u32::from(first) - 0xD800) << 10) + (u32::from(second) - 0xDC00);
            char::from_u32(cp).ok_or_else(|| JsonError::new(JsonErrorKind::InvalidEscape, esc_span))
        } else if (0xDC00..=0xDFFF).contains(&first) {
            Err(JsonError::new(JsonErrorKind::InvalidEscape, esc_span))
        } else {
            char::from_u32(u32::from(first))
                .ok_or_else(|| JsonError::new(JsonErrorKind::InvalidEscape, esc_span))
        }
    }

    fn read_hex4(&mut self, esc_span: Span) -> Result<u16, JsonError> {
        if self.pos + 4 > self.bytes.len() {
            return Err(JsonError::new(JsonErrorKind::InvalidEscape, esc_span));
        }
        let mut val: u16 = 0;
        for _ in 0..4 {
            let digit = match self.bytes[self.pos] {
                b'0'..=b'9' => u16::from(self.bytes[self.pos] - b'0'),
                b'a'..=b'f' => u16::from(self.bytes[self.pos] - b'a' + 10),
                b'A'..=b'F' => u16::from(self.bytes[self.pos] - b'A' + 10),
                _ => return Err(JsonError::new(JsonErrorKind::InvalidEscape, esc_span)),
            };
            self.advance_ascii(1);
            val = (val << 4) | digit;
        }
        Ok(val)
    }

    fn lex_number(&mut self, start: Span) -> Result<TokenKind, JsonError> {
        let start_pos = self.pos;
        if self.peek() == Some(b'-') {
            self.advance_ascii(1);
        }
        match self.peek() {
            Some(b'0') => {
                self.advance_ascii(1);
                if matches!(self.peek(), Some(b'0'..=b'9')) {
                    return Err(JsonError::new(JsonErrorKind::InvalidNumber, start));
                }
            }
            Some(b'1'..=b'9') => self.eat_digits(),
            _ => return Err(JsonError::new(JsonErrorKind::InvalidNumber, start)),
        }
        let mut is_int = true;
        if self.peek() == Some(b'.') {
            is_int = false;
            self.advance_ascii(1);
            if !matches!(self.peek(), Some(b'0'..=b'9')) {
                return Err(JsonError::new(JsonErrorKind::InvalidNumber, start));
            }
            self.eat_digits();
        }
        if matches!(self.peek(), Some(b'e' | b'E')) {
            is_int = false;
            self.advance_ascii(1);
            if matches!(self.peek(), Some(b'+' | b'-')) {
                self.advance_ascii(1);
            }
            if !matches!(self.peek(), Some(b'0'..=b'9')) {
                return Err(JsonError::new(JsonErrorKind::InvalidNumber, start));
            }
            self.eat_digits();
        }
        if is_int && let Ok(n) = self.src[start_pos..self.pos].parse::<i64>() {
            return Ok(TokenKind::Int(n));
        }
        Ok(TokenKind::Number)
    }

    fn eat_digits(&mut self) {
        while matches!(self.peek(), Some(b'0'..=b'9')) {
            self.advance_ascii(1);
        }
    }
}
