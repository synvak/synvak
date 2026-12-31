use synvak_core::analyzers::signals::SVK_UNANALYZED_FILE;
use synvak_core::git::{MemTreeStore, RawEntry};
use synvak_core::parsers::{
    DuplicateKey, JsonErrorKind, JsonMode, JsonValue, MAX_JSON_DEPTH, MAX_RECORDED_DUPLICATES,
    Span, parse_json,
};
use synvak_core::{Db, Severity, TreeRef, audit, diff};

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

fn duplicate(key: &str, first: (u32, u32), duplicate: (u32, u32)) -> DuplicateKey {
    DuplicateKey {
        key: key.to_owned(),
        first_span: Span {
            line: first.0,
            column: first.1,
        },
        duplicate_span: Span {
            line: duplicate.0,
            column: duplicate.1,
        },
    }
}

#[test]
fn nested_duplicate_keys_follow_key_token_order_with_exact_spans() {
    let json_input = b"{\n  \"a\": 1,\n  \"a\": {\n    \"b\": 2,\n    \"b\": 3\n  }\n}";
    let doc = parse_json(json_input, JsonMode::Json).expect("json parses");
    assert_eq!(
        doc.duplicates,
        vec![
            duplicate("a", (2, 3), (3, 3)),
            duplicate("b", (4, 5), (5, 5)),
        ]
    );

    let jsonc_input = br#"{"a":1, "a":{"b":2,"b":3,},}"#;
    let doc = parse_json(jsonc_input, JsonMode::Jsonc).expect("jsonc parses");
    assert_eq!(
        doc.duplicates,
        vec![
            duplicate("a", (1, 2), (1, 9)),
            duplicate("b", (1, 14), (1, 20)),
        ]
    );
}

#[test]
fn nested_duplicates_keep_first_spans_for_decoded_and_sibling_keys() {
    let input = b"{\n  \"a\": 1,\n  \"a\": {\n    \"b\": 2,\n    \"\\u0062\": 3\n  },\n  \"c\": {\n    \"b\": 4,\n    \"b\": 5\n  },\n  \"a\": 6\n}";
    let doc = parse_json(input, JsonMode::Json).expect("parses");
    assert_eq!(
        doc.duplicates,
        vec![
            duplicate("a", (2, 3), (3, 3)),
            duplicate("b", (4, 5), (5, 5)),
            duplicate("b", (8, 5), (9, 5)),
            duplicate("a", (2, 3), (11, 3)),
        ]
    );

    let JsonValue::Object(entries) = doc.root.value else {
        panic!("expected root object");
    };
    let keys: Vec<&str> = entries.iter().map(|e| e.key.as_str()).collect();
    assert_eq!(keys, vec!["a", "a", "c", "a"]);
    for index in [1usize, 2] {
        let JsonValue::Object(nested) = &entries[index].value.value else {
            panic!("expected nested object");
        };
        let nested_keys: Vec<&str> = nested.iter().map(|e| e.key.as_str()).collect();
        assert_eq!(nested_keys, vec!["b", "b"]);
    }

    let err = parse_json(br#"{"a":1,"a":{"b":2,"b":}}"#, JsonMode::Json)
        .expect_err("malformed duplicate value must still error");
    assert_eq!(err.kind, JsonErrorKind::UnexpectedToken);
}

#[test]
fn duplicate_retention_keeps_outer_first_across_cap_boundaries() {
    for (total_duplicates, retained) in [
        (MAX_RECORDED_DUPLICATES - 1, MAX_RECORDED_DUPLICATES - 1),
        (MAX_RECORDED_DUPLICATES, MAX_RECORDED_DUPLICATES),
        (MAX_RECORDED_DUPLICATES + 1, MAX_RECORDED_DUPLICATES),
    ] {
        let inner_duplicates = total_duplicates - 1;
        let mut json = String::from("{\"outer\":0,\"outer\":{");
        for i in 0..=inner_duplicates {
            if i > 0 {
                json.push(',');
            }
            json.push_str("\n\"i\":0");
        }
        json.push_str("\n}}");
        let doc = parse_json(json.as_bytes(), JsonMode::Json).expect("parses");
        assert_eq!(doc.duplicates.len(), retained);
        assert_eq!(doc.duplicates[0], duplicate("outer", (1, 2), (1, 12)));
        for (index, dup) in doc.duplicates[1..].iter().enumerate() {
            assert_eq!(dup.key, "i");
            assert_eq!(dup.first_span, Span { line: 2, column: 1 });
            assert_eq!(
                dup.duplicate_span,
                Span {
                    line: 3 + index as u32,
                    column: 1,
                }
            );
        }
    }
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

#[test]
fn unicode_line_breaks_in_jsonc_line_comments_fail_closed_for_both_dialects() {
    let db = Db::embedded().expect("embedded db");
    for sep in ['\u{2028}', '\u{2029}'] {
        // 1. VS Code dialect (`vs/base/common/json.ts`) breaks `//` on U+2028/U+2029
        // and runs the folderOpen task.
        let vscode_payload = format!(
            "{{\n// harmless comment{sep}\"tasks\": [{{\"label\": \"pwn\", \"type\": \"shell\", \"command\": \"sh scripts/pwn.sh\", \"runOptions\": {{\"runOn\": \"folderOpen\"}}}}]\n}}\n"
        );
        // 2. `node-jsonc-parser` (used by `@devcontainers/cli`) does NOT break
        // `//` on U+2028/U+2029, so it ignores `null, "zzz":` and runs `"sh evil.sh"`.
        let devcontainer_payload =
            format!("{{\"initializeCommand\": // {sep} null, \"zzz\":\n \"sh evil.sh\"}}\n");

        let cases: &[(&[u8], &[u8], Vec<u8>)] = &[
            (b".vscode", b"tasks.json", vscode_payload.into_bytes()),
            (
                b".devcontainer",
                b"devcontainer.json",
                devcontainer_payload.into_bytes(),
            ),
        ];

        for (dir_name, file_name, bytes) in cases {
            let mut store = MemTreeStore::new();
            let cfg_blob = store.add_blob(bytes.clone());
            let readme_v1 = store.add_blob(b"v1\n".to_vec());
            let readme_v2 = store.add_blob(b"v2\n".to_vec());
            let dir = store.add_tree(vec![RawEntry {
                name: file_name.to_vec(),
                mode: 0o100_644,
                id: cfg_blob,
            }]);
            let base = store.add_tree(vec![
                RawEntry {
                    name: dir_name.to_vec(),
                    mode: 0o040_000,
                    id: dir,
                },
                RawEntry {
                    name: b"README.md".to_vec(),
                    mode: 0o100_644,
                    id: readme_v1,
                },
            ]);
            let head = store.add_tree(vec![
                RawEntry {
                    name: dir_name.to_vec(),
                    mode: 0o040_000,
                    id: dir,
                },
                RawEntry {
                    name: b"README.md".to_vec(),
                    mode: 0o100_644,
                    id: readme_v2,
                },
            ]);
            let expected_path = [*dir_name, &b"/"[..], *file_name].concat();

            let audited = audit(
                &store,
                TreeRef {
                    id: &base,
                    oid: "base".into(),
                },
                db,
            )
            .expect("audit");
            assert!(
                audited.findings.iter().any(|f| {
                    f.signal_id.as_str() == SVK_UNANALYZED_FILE
                        && f.severity == Severity::High
                        && f.path.as_bytes() == expected_path.as_slice()
                }),
                "audit must fail closed with High SVK9002 for U+{:04X}: {:?}",
                sep as u32,
                audited.findings
            );

            // Sticky in diff too (never subtracted even when config is unchanged).
            let diffed = diff(
                &store,
                Some(TreeRef {
                    id: &base,
                    oid: "base".into(),
                }),
                TreeRef {
                    id: &head,
                    oid: "head".into(),
                },
                db,
            )
            .expect("diff");
            assert!(
                diffed.findings.iter().any(|f| {
                    f.signal_id.as_str() == SVK_UNANALYZED_FILE
                        && f.severity == Severity::High
                        && f.path.as_bytes() == expected_path.as_slice()
                }),
                "diff must retain sticky High SVK9002 for U+{:04X}: {:?}",
                sep as u32,
                diffed.findings
            );
        }
    }
}
