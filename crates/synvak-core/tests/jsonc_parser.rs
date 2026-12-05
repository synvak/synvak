use synvak_core::parsers::{
    DuplicateKey, JsonErrorKind, JsonMode, JsonValue, MAX_JSON_DEPTH, Span, parse_json,
};

#[test]
fn handles_trailing_and_invalid_commas_per_dialect() {
    let doc = parse_json(br#"{"a": [1, 2,],}"#, JsonMode::Jsonc).expect("jsonc parses");
    assert!(doc.duplicates.is_empty());
    let JsonValue::Object(entries) = doc.root.value else {
        panic!("expected object");
    };
    assert_eq!(entries.len(), 1);
    assert_eq!(entries[0].key, "a");

    assert_eq!(
        parse_json(br#"{"a": 1,}"#, JsonMode::Json)
            .expect_err("trailing object comma")
            .kind,
        JsonErrorKind::TrailingComma
    );
    assert_eq!(
        parse_json(b"[1,]", JsonMode::Json)
            .expect_err("trailing array comma")
            .kind,
        JsonErrorKind::TrailingComma
    );

    for bad in [
        &b"[1,,2]"[..],
        b"[,1]",
        br#"{"a":1,,"b":2}"#,
        br#"{,"a":1}"#,
    ] {
        for mode in [JsonMode::Json, JsonMode::Jsonc] {
            assert_eq!(
                parse_json(bad, mode).expect_err("bad comma").kind,
                JsonErrorKind::UnexpectedToken
            );
        }
    }
}

#[test]
fn x22_preserves_and_reports_duplicate_keys_including_unicode_escapes() {
    let input = b"{\n  \"scripts\": {\n    \"postinstall\": \"echo benign\",\n    \"post\\u0069nstall\": \"echo evil\",\n    \"postinstall\": \"echo third\"\n  }\n}\n";
    let doc = parse_json(input, JsonMode::Json).expect("parses");

    assert_eq!(
        doc.duplicates,
        vec![
            DuplicateKey {
                key: "postinstall".to_owned(),
                first_span: Span { line: 3, column: 5 },
                duplicate_span: Span { line: 4, column: 5 },
            },
            DuplicateKey {
                key: "postinstall".to_owned(),
                first_span: Span { line: 3, column: 5 },
                duplicate_span: Span { line: 5, column: 5 },
            },
        ]
    );

    let JsonValue::Object(root) = doc.root.value else {
        panic!("expected root object");
    };
    let JsonValue::Object(scripts) = &root[0].value.value else {
        panic!("expected scripts object");
    };
    let values: Vec<&str> = scripts
        .iter()
        .map(|e| match &e.value.value {
            JsonValue::Str(s) => s.as_str(),
            other => panic!("unexpected value: {other:?}"),
        })
        .collect();
    assert_eq!(values, vec!["echo benign", "echo evil", "echo third"]);
}

#[test]
fn sibling_objects_with_same_key_are_not_duplicates() {
    let input = br#"{"tasks": [{"runOn": "default"}, {"runOn": "folderOpen"}]}"#;
    let doc = parse_json(input, JsonMode::Jsonc).expect("parses");
    assert!(doc.duplicates.is_empty());
}

#[test]
fn enforces_max_nesting_depth_fail_closed() {
    let ok_arrays = format!(
        "{}{}",
        "[".repeat(MAX_JSON_DEPTH),
        "]".repeat(MAX_JSON_DEPTH)
    );
    assert!(parse_json(ok_arrays.as_bytes(), JsonMode::Json).is_ok());

    let too_deep_arrays = format!(
        "{}{}",
        "[".repeat(MAX_JSON_DEPTH + 1),
        "]".repeat(MAX_JSON_DEPTH + 1)
    );
    assert_eq!(
        parse_json(too_deep_arrays.as_bytes(), JsonMode::Json)
            .expect_err("array depth")
            .kind,
        JsonErrorKind::MaxDepthExceeded
    );

    let mut deep_obj = String::new();
    for _ in 0..=MAX_JSON_DEPTH {
        deep_obj.push_str("{\"a\":");
    }
    deep_obj.push('1');
    for _ in 0..=MAX_JSON_DEPTH {
        deep_obj.push('}');
    }
    assert_eq!(
        parse_json(deep_obj.as_bytes(), JsonMode::Json)
            .expect_err("object depth")
            .kind,
        JsonErrorKind::MaxDepthExceeded
    );
}

#[test]
fn reports_invalid_utf8_trailing_tokens_and_empty_inputs() {
    let bad_utf8 = b"{\r\n  \"a\": \xff\n}";
    let err = parse_json(bad_utf8, JsonMode::Json).expect_err("invalid utf8");
    assert_eq!(err.kind, JsonErrorKind::InvalidUtf8);
    assert_eq!(err.span, Span { line: 2, column: 8 });

    let err = parse_json(b"{} {}", JsonMode::Json).expect_err("trailing tokens");
    assert_eq!(err.kind, JsonErrorKind::TrailingTokens);
    assert_eq!(err.span, Span { line: 1, column: 4 });

    for empty in [&b""[..], b"   \n\t ", b"// only comment"] {
        assert_eq!(
            parse_json(empty, JsonMode::Jsonc)
                .expect_err("empty input")
                .kind,
            JsonErrorKind::UnexpectedToken
        );
    }
}
