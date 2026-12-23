//! Unit tests for [`Db::candidates`], split out to keep `db.rs` under the size limit.

use super::Db;

fn database(entries: &[(&str, &[&str])]) -> Db {
    let files: Vec<(String, String)> = entries
        .iter()
        .map(|(name, paths)| {
            let paths: Vec<String> = paths.iter().map(|p| format!("'{p}'")).collect();
            let text = format!(
                r#"
id = "ide.test.{name}"
status = "active"
title = "T"
description = "D"
format = "text"
execution_context = "host"
platforms = ["linux"]
paths = [{}]

[[tools]]
name = "t"
trigger = "auto"
gate = "none"

[[evidence]]
url = "https://example.com/doc"
kind = "official_doc"
checked_at = "2026-12-04"
"#,
                paths.join(", ")
            );
            (format!("ide/ide.test.{name}.toml"), text)
        })
        .collect();
    let borrowed: Vec<(&str, &str)> = files
        .iter()
        .map(|(p, t)| (p.as_str(), t.as_str()))
        .collect();
    Db::from_files(&borrowed).expect("valid db")
}

fn names<'a>(db: &'a Db, file_name: &[u8]) -> Vec<&'a str> {
    db.candidates(file_name)
        .into_iter()
        .map(|e| e.id.trim_start_matches("ide.test."))
        .collect()
}

#[test]
fn file_names_are_compared_ignoring_ascii_case() {
    let db = database(&[("mixed", &[".VSCode/Tasks.JSON"])]);
    for name in [&b"tasks.json"[..], b"TASKS.JSON", b"Tasks.JSON"] {
        assert_eq!(names(&db, name), ["mixed"], "{name:?}");
    }
}

#[test]
fn only_the_last_segment_is_indexed() {
    let db = database(&[("envrc", &["**/.envrc"]), ("nested", &["a/*/b/run.sh"])]);
    assert_eq!(names(&db, b".envrc"), ["envrc"]);
    assert_eq!(names(&db, b"run.sh"), ["nested"]);
    assert!(names(&db, b"a").is_empty());
    assert!(names(&db, b"**").is_empty());
}

#[test]
fn wildcard_last_segments_are_always_returned() {
    let db = database(&[
        ("literal", &["a.txt"]),
        ("star", &["dir/*.code-workspace"]),
        ("mixed", &["other.txt", "**/pre*"]),
    ]);
    assert_eq!(names(&db, b"unrelated"), ["mixed", "star"]);
    assert_eq!(names(&db, b"a.txt"), ["literal", "mixed", "star"]);
}

#[test]
fn an_entry_hit_by_several_patterns_is_returned_once() {
    let db = database(&[("many", &["x.json", "a/X.json", "**/x.JSON", "*.json"])]);
    assert_eq!(names(&db, b"x.json"), ["many"]);
}

#[test]
fn results_are_in_id_order() {
    let db = database(&[
        ("d", &["f"]),
        ("b", &["*"]),
        ("c", &["f"]),
        ("a", &["x/f"]),
        ("e", &["f*"]),
    ]);
    assert_eq!(names(&db, b"f"), ["a", "b", "c", "d", "e"]);
}

#[test]
fn non_utf8_file_names_do_not_panic() {
    let db = database(&[("literal", &["a.txt"]), ("star", &["*.txt"])]);
    assert_eq!(names(&db, b"\xff\xfe.TXT"), ["star"]);
    assert_eq!(names(&db, b""), ["star"]);
}

#[test]
fn unrelated_name_without_wildcards_gives_nothing() {
    let db = database(&[("literal", &["a.txt", "**/b.txt"])]);
    assert!(names(&db, b"c.txt").is_empty());
    assert!(names(&db, b"a.txt.bak").is_empty());
}
