use synvak_core::parsers::jsonc::lexer::{Lexer, TokenKind};
use synvak_core::parsers::{JsonErrorKind, JsonMode, Span};

fn lex_all(src: &str, mode: JsonMode) -> Vec<TokenKind> {
    let mut lex = Lexer::new(src, mode);
    let mut out = Vec::new();
    loop {
        let tok = lex.next_token().expect("valid token");
        if tok.kind == TokenKind::Eof {
            break;
        }
        out.push(tok.kind);
    }
    out
}

#[test]
fn lexes_punctuation_keywords_comments_and_bom() {
    let src = "\u{FEFF}// line\n{/* block\n*/\"k\": [true, false, null]}";
    let tokens = lex_all(src, JsonMode::Jsonc);
    assert_eq!(
        tokens,
        vec![
            TokenKind::LBrace,
            TokenKind::Str("k".to_owned()),
            TokenKind::Colon,
            TokenKind::LBracket,
            TokenKind::True,
            TokenKind::Comma,
            TokenKind::False,
            TokenKind::Comma,
            TokenKind::Null,
            TokenKind::RBracket,
            TokenKind::RBrace,
        ]
    );

    assert_eq!(
        Lexer::new("// c", JsonMode::Json)
            .next_token()
            .expect_err("comment in strict json")
            .kind,
        JsonErrorKind::UnexpectedToken
    );
    assert_eq!(
        Lexer::new("\u{FEFF}{}", JsonMode::Json)
            .next_token()
            .expect_err("bom in strict json")
            .kind,
        JsonErrorKind::UnexpectedToken
    );
    let err = Lexer::new("/* unclosed", JsonMode::Jsonc)
        .next_token()
        .expect_err("unterminated comment");
    assert_eq!(err.kind, JsonErrorKind::UnterminatedComment);
    assert_eq!(err.span, Span { line: 1, column: 1 });
}

#[test]
fn lexes_integers_and_non_int_numbers_without_floats() {
    let tokens = lex_all(
        "0 -0 42 -9223372036854775808 9223372036854775807 1.5 1e10 -2.5E-3 99999999999999999999",
        JsonMode::Json,
    );
    assert_eq!(
        tokens,
        vec![
            TokenKind::Int(0),
            TokenKind::Int(0),
            TokenKind::Int(42),
            TokenKind::Int(i64::MIN),
            TokenKind::Int(i64::MAX),
            TokenKind::Number,
            TokenKind::Number,
            TokenKind::Number,
            TokenKind::Number,
        ]
    );

    for bad in ["01", "-01", ".5", "1.", "1e", "1e+", "+1", "-"] {
        let err = Lexer::new(bad, JsonMode::Json)
            .next_token()
            .expect_err("invalid number");
        assert!(matches!(
            err.kind,
            JsonErrorKind::InvalidNumber | JsonErrorKind::UnexpectedToken
        ));
    }
}

#[test]
fn decodes_escapes_and_surrogates_and_rejects_invalid_strings() {
    let tokens = lex_all(r#""a\"\\\/\b\f\n\r\t\u0041\uD83D\uDE00""#, JsonMode::Json);
    assert_eq!(
        tokens,
        vec![TokenKind::Str("a\"\\/\u{0008}\u{000C}\n\r\tA😀".to_owned())]
    );

    for bad in [
        r#""\x41""#,
        r#""\u12""#,
        r#""\u123G""#,
        r#""\uD83D""#,
        r#""\uD83D\u0041""#,
        r#""\uDE00""#,
        "\"raw\nnewline\"",
        "\"raw\ttab\"",
        "\"raw\x00nul\"",
    ] {
        assert_eq!(
            Lexer::new(bad, JsonMode::Json)
                .next_token()
                .expect_err("invalid escape")
                .kind,
            JsonErrorKind::InvalidEscape
        );
    }
    assert_eq!(
        Lexer::new(r#""unterminated"#, JsonMode::Json)
            .next_token()
            .expect_err("unterminated string")
            .kind,
        JsonErrorKind::UnterminatedString
    );
}

#[test]
fn jsonc_line_comments_terminate_on_unicode_line_breaks_like_vscode() {
    for sep in ['\u{2028}', '\u{2029}'] {
        let src = format!("{{// note{sep}\"a\": 1}}");
        let mut lex = Lexer::new(&src, JsonMode::Jsonc);
        assert_eq!(lex.next_token().expect("lbrace").kind, TokenKind::LBrace);
        let key = lex.next_token().expect("key after unicode line break");
        assert_eq!(key.kind, TokenKind::Str("a".to_owned()));
        assert_eq!(key.span, Span { line: 2, column: 1 });
        assert_eq!(lex.next_token().expect("colon").kind, TokenKind::Colon);
        assert_eq!(lex.next_token().expect("int").kind, TokenKind::Int(1));
        assert_eq!(lex.next_token().expect("rbrace").kind, TokenKind::RBrace);
        assert_eq!(lex.next_token().expect("eof").kind, TokenKind::Eof);

        // Consecutive comments separated only by U+2028 / U+2029.
        let chained = format!("// one{sep}// two{sep}42");
        assert_eq!(lex_all(&chained, JsonMode::Jsonc), vec![TokenKind::Int(42)]);

        // Strict RFC 8259 JSON rejects U+2028/U+2029 outside strings.
        let strict = format!("{{{sep}\"a\": 1}}");
        let mut strict_lex = Lexer::new(&strict, JsonMode::Json);
        assert_eq!(
            strict_lex.next_token().expect("lbrace").kind,
            TokenKind::LBrace
        );
        assert_eq!(
            strict_lex
                .next_token()
                .expect_err("strict json rejects unicode line break")
                .kind,
            JsonErrorKind::UnexpectedToken
        );

        // Literal U+2028/U+2029 inside strings remain valid in both modes.
        let in_str = format!("\"x{sep}y\"");
        for mode in [JsonMode::Json, JsonMode::Jsonc] {
            assert_eq!(
                lex_all(&in_str, mode),
                vec![TokenKind::Str(format!("x{sep}y"))]
            );
        }
    }
}
