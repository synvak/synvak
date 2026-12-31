//! Integration tests for the clearer `SVK1001` message on changed JSON launchers.

use synvak_core::analyzers::signals::{SVK_AUTORUN_MATCH, SVK_UNANALYZED_FILE};
use synvak_core::engine::{Report, TreeRef, audit, diff};
use synvak_core::finding::{Finding, Severity};
use synvak_core::git::{MemId, MemTreeStore, RawEntry};
use synvak_core::output::MAX_SNIPPET_CHARS;
use synvak_db::Db;

const TODAY_MESSAGE: &str = "repository configuration matches known execution trigger";
const SAME_COMMAND_MESSAGE: &str = "the launcher command is the same; other fields changed";
const PATH: &[u8] = b".devcontainer/devcontainer.json";

fn tref<'a>(id: &'a MemId, oid: &str) -> TreeRef<'a, MemId> {
    TreeRef {
        id,
        oid: oid.into(),
    }
}

fn file(name: &[u8], id: MemId) -> RawEntry<MemId> {
    RawEntry {
        name: name.to_vec(),
        mode: 0o100_644,
        id,
    }
}

fn dir(name: &[u8], id: MemId) -> RawEntry<MemId> {
    RawEntry {
        name: name.to_vec(),
        mode: 0o040_000,
        id,
    }
}

fn devcontainer(store: &mut MemTreeStore, content: &str) -> MemId {
    let blob = store.add_blob(content.as_bytes().to_vec());
    let payload = store.add_tree(vec![file(b"devcontainer.json", blob)]);
    store.add_tree(vec![dir(b".devcontainer", payload)])
}

fn vscode_tasks(store: &mut MemTreeStore, content: &str) -> MemId {
    let blob = store.add_blob(content.as_bytes().to_vec());
    let payload = store.add_tree(vec![file(b"tasks.json", blob)]);
    store.add_tree(vec![dir(b".vscode", payload)])
}

fn auto_run(store: &mut MemTreeStore, content: &str) -> MemId {
    let blob = store.add_blob(content.as_bytes().to_vec());
    let payload = store.add_tree(vec![file(b"run.json", blob)]);
    store.add_tree(vec![dir(b".auto", payload)])
}

fn autorun_at<'a>(rep: &'a Report, path: &[u8]) -> &'a Finding {
    let matches: Vec<&Finding> = rep
        .findings
        .iter()
        .filter(|f| f.signal_id.as_str() == SVK_AUTORUN_MATCH && f.path.as_bytes() == path)
        .collect();
    assert_eq!(matches.len(), 1, "findings: {:#?}", rep.findings);
    matches[0]
}

fn autorun(rep: &Report) -> &Finding {
    autorun_at(rep, PATH)
}

fn script_ref_trigger_db() -> Db {
    let entry = "id = \"ide.test.script-ref-trigger\"\nstatus = \"active\"\ntitle = \"T\"\n\
        description = \"D\"\nformat = \"jsonc\"\nexecution_context = \"host\"\n\
        platforms = [\"linux\"]\npaths = [\".auto/run.json\"]\n\
        script_ref_fields = [[\"command\"]]\n\
        [[tools]]\nname = \"t\"\ntrigger = \"auto_after_consent\"\ngate = \"trust\"\n\
        [[match]]\nkind = \"key_exists\"\nselector = [\"trigger\"]\n\
        [[evidence]]\nurl = \"https://example.com/ide.test.script-ref-trigger\"\n\
        kind = \"official_doc\"\nchecked_at = \"2026-12-12\"\n";
    Db::from_files(&[("ide/ide.test.script-ref-trigger.toml", entry)]).expect("valid synthetic db")
}

#[test]
fn audit_keeps_todays_message_without_base() {
    let db = Db::embedded().expect("embedded db");
    let mut store = MemTreeStore::new();
    let head = devcontainer(
        &mut store,
        r#"{"image":"new","postCreateCommand":"echo synvak-fixture"}"#,
    );

    let rep = audit(&store, tref(&head, "h1"), db).expect("audit");
    let finding = autorun(&rep);
    assert_eq!(finding.message, TODAY_MESSAGE);
    assert!(finding.snippet.is_none());
}

#[test]
fn changed_image_only_explains_same_command() {
    let db = Db::embedded().expect("embedded db");
    let mut store = MemTreeStore::new();
    let base = devcontainer(
        &mut store,
        r#"{"image":"old","postCreateCommand":"echo synvak-fixture"}"#,
    );
    let head = devcontainer(
        &mut store,
        r#"{"image":"new","postCreateCommand":"echo synvak-fixture"}"#,
    );

    let rep = diff(&store, Some(tref(&base, "b1")), tref(&head, "h1"), db).expect("diff");
    let finding = autorun(&rep);
    assert_eq!(finding.severity, Severity::High);
    assert_eq!(finding.message, SAME_COMMAND_MESSAGE);
    let snippet = finding.snippet.as_ref().expect("snippet").as_str();
    assert!(snippet.contains("image"), "{snippet}");
    assert!(!snippet.contains("postCreateCommand"), "{snippet}");
}

#[test]
fn changed_command_keeps_todays_message() {
    let db = Db::embedded().expect("embedded db");
    let mut store = MemTreeStore::new();
    let base = devcontainer(&mut store, r#"{"postCreateCommand":"echo synvak-fixture"}"#);
    let head = devcontainer(&mut store, r#"{"postCreateCommand":"echo other"}"#);

    let rep = diff(&store, Some(tref(&base, "b1")), tref(&head, "h1"), db).expect("diff");
    let finding = autorun(&rep);
    assert_eq!(finding.message, TODAY_MESSAGE);
    assert!(finding.snippet.is_none());
}

#[test]
fn changed_field_with_control_char_is_escaped_in_snippet_only() {
    let db = Db::embedded().expect("embedded db");
    let mut store = MemTreeStore::new();
    let base = devcontainer(
        &mut store,
        r#"{"image":"old","postCreateCommand":"echo synvak-fixture"}"#,
    );
    let head = devcontainer(
        &mut store,
        r#"{"image":"new","postCreateCommand":"echo synvak-fixture","\u001b[31mevil":"x"}"#,
    );

    let rep = diff(&store, Some(tref(&base, "b1")), tref(&head, "h1"), db).expect("diff");
    let finding = autorun(&rep);
    assert_eq!(finding.message, SAME_COMMAND_MESSAGE);
    assert!(!finding.message.contains('\u{1b}'));
    assert!(!finding.message.contains("evil"));
    let snippet = finding.snippet.as_ref().expect("snippet").as_str();
    assert!(!snippet.contains('\u{1b}'), "{snippet:?}");
    assert!(snippet.contains("\\x1b[31mevil"), "{snippet}");
    assert!(snippet.contains("image"), "{snippet}");
}

#[test]
fn duplicate_json_key_in_head_keeps_todays_message() {
    let db = Db::embedded().expect("embedded db");
    let mut store = MemTreeStore::new();
    let base = devcontainer(
        &mut store,
        r#"{"image":"old","postCreateCommand":"echo synvak-fixture"}"#,
    );
    let head = devcontainer(
        &mut store,
        r#"{"image":"new","image":"dup","postCreateCommand":"echo synvak-fixture"}"#,
    );

    let rep = diff(&store, Some(tref(&base, "b1")), tref(&head, "h1"), db).expect("diff");
    let finding = autorun(&rep);
    assert_eq!(finding.message, TODAY_MESSAGE);
    assert!(finding.snippet.is_none());
}

#[test]
fn unparseable_base_json_keeps_todays_message() {
    let db = Db::embedded().expect("embedded db");
    let mut store = MemTreeStore::new();
    let base = devcontainer(&mut store, "{not valid json");
    let head = devcontainer(
        &mut store,
        r#"{"image":"new","postCreateCommand":"echo synvak-fixture"}"#,
    );

    let rep = diff(&store, Some(tref(&base, "b1")), tref(&head, "h1"), db).expect("diff");
    let finding = autorun(&rep);
    assert_eq!(finding.message, TODAY_MESSAGE);
    assert!(finding.snippet.is_none());
}

#[test]
fn unparseable_head_json_keeps_todays_unanalyzed_finding() {
    let db = Db::embedded().expect("embedded db");
    let mut store = MemTreeStore::new();
    let base = devcontainer(&mut store, r#"{"postCreateCommand":"echo synvak-fixture"}"#);
    let head = devcontainer(&mut store, "{not valid json");

    let rep = diff(&store, Some(tref(&base, "b1")), tref(&head, "h1"), db).expect("diff");
    assert!(
        !rep.findings
            .iter()
            .any(|f| f.signal_id.as_str() == SVK_AUTORUN_MATCH)
    );
    let unanalyzed: Vec<&Finding> = rep
        .findings
        .iter()
        .filter(|f| {
            f.signal_id.as_str() == SVK_UNANALYZED_FILE
                && f.path.as_bytes() == PATH
                && f.message == "tier-1 JSON/JSONC parse failure"
        })
        .collect();
    assert_eq!(unanalyzed.len(), 1, "findings: {:#?}", rep.findings);
    assert!(unanalyzed[0].snippet.is_none());
}

#[test]
fn duplicate_json_key_in_base_keeps_todays_message() {
    let db = Db::embedded().expect("embedded db");
    let mut store = MemTreeStore::new();
    let base = devcontainer(
        &mut store,
        r#"{"image":"old","image":"dup","postCreateCommand":"echo synvak-fixture"}"#,
    );
    let head = devcontainer(
        &mut store,
        r#"{"image":"new","postCreateCommand":"echo synvak-fixture"}"#,
    );

    let rep = diff(&store, Some(tref(&base, "b1")), tref(&head, "h1"), db).expect("diff");
    let finding = autorun(&rep);
    assert_eq!(finding.message, TODAY_MESSAGE);
    assert!(finding.snippet.is_none());
}

#[test]
fn unrelated_task_label_change_explains_same_command() {
    let db = Db::embedded().expect("embedded db");
    let mut store = MemTreeStore::new();
    let base = vscode_tasks(
        &mut store,
        r#"{"tasks":[{"label":"old","type":"shell","command":"echo synvak-fixture","args":["a"],"runOptions":{"runOn":"folderOpen"}}]}"#,
    );
    let head = vscode_tasks(
        &mut store,
        r#"{"tasks":[{"label":"new","type":"shell","command":"echo synvak-fixture","args":["a"],"runOptions":{"runOn":"folderOpen"}}]}"#,
    );

    let rep = diff(&store, Some(tref(&base, "b1")), tref(&head, "h1"), db).expect("diff");
    let finding = autorun_at(&rep, b".vscode/tasks.json");
    assert_eq!(finding.message, SAME_COMMAND_MESSAGE);
    let snippet = finding.snippet.as_ref().expect("snippet").as_str();
    assert_eq!(snippet, "changed: tasks");
}

#[test]
fn comment_only_change_with_decimal_number_keeps_todays_message() {
    let db = Db::embedded().expect("embedded db");
    let mut store = MemTreeStore::new();
    let base = devcontainer(
        &mut store,
        r#"{"postCreateCommand":"echo synvak-fixture","number":1.5}"#,
    );
    let head = devcontainer(
        &mut store,
        "{\n  // only a comment\n  \"postCreateCommand\":\"echo synvak-fixture\",\n  \"number\": 1.5\n}\n",
    );

    let rep = diff(&store, Some(tref(&base, "b1")), tref(&head, "h1"), db).expect("diff");
    let finding = autorun(&rep);
    assert_eq!(finding.message, TODAY_MESSAGE);
    assert!(finding.snippet.is_none());
}

#[test]
fn identical_json_number_selected_value_keeps_todays_message() {
    let db = Db::embedded().expect("embedded db");
    let mut store = MemTreeStore::new();
    let base = devcontainer(&mut store, r#"{"image":"old","postCreateCommand":1.5}"#);
    let head = devcontainer(&mut store, r#"{"image":"new","postCreateCommand":1.5}"#);

    let rep = diff(&store, Some(tref(&base, "b1")), tref(&head, "h1"), db).expect("diff");
    let finding = autorun(&rep);
    assert_eq!(finding.message, TODAY_MESSAGE);
    assert!(finding.snippet.is_none());
}

#[test]
fn changed_folder_open_task_command_keeps_todays_message() {
    let db = Db::embedded().expect("embedded db");
    let mut store = MemTreeStore::new();
    let base = vscode_tasks(
        &mut store,
        r#"{"tasks":[{"label":"a","type":"shell","command":"echo old","runOptions":{"runOn":"folderOpen"}}]}"#,
    );
    let head = vscode_tasks(
        &mut store,
        r#"{"tasks":[{"label":"a","type":"shell","command":"rm -rf /","runOptions":{"runOn":"folderOpen"}}]}"#,
    );

    let rep = diff(&store, Some(tref(&base, "b1")), tref(&head, "h1"), db).expect("diff");
    let finding = autorun_at(&rep, b".vscode/tasks.json");
    assert_eq!(finding.severity, Severity::High);
    assert_eq!(finding.message, TODAY_MESSAGE);
    assert!(finding.snippet.is_none());
}

#[test]
fn changed_script_ref_command_keeps_todays_message() {
    let db = script_ref_trigger_db();
    let mut store = MemTreeStore::new();
    let base = auto_run(&mut store, r#"{"trigger":"go","command":"echo old"}"#);
    let head = auto_run(&mut store, r#"{"trigger":"go","command":"rm -rf /"}"#);

    let rep = diff(&store, Some(tref(&base, "b1")), tref(&head, "h1"), &db).expect("diff");
    let finding = autorun_at(&rep, b".auto/run.json");
    assert_eq!(finding.message, TODAY_MESSAGE);
    assert!(finding.snippet.is_none());
}

#[test]
fn many_changed_top_level_keys_stay_bounded_in_snippet() {
    let db = Db::embedded().expect("embedded db");
    let mut store = MemTreeStore::new();
    let long_key = format!("a_{}", "x".repeat(70));
    let control_key = "h\u{1b}[31m";
    let build = |changed: &str| {
        let mut doc = String::from("{\"postCreateCommand\":\"echo synvak-fixture\"");
        for i in 0..30 {
            doc.push_str(&format!(",\"pad_{i:02}\":\"same\""));
        }
        doc.push_str(&format!(",\"{long_key}\":\"{changed}\""));
        doc.push_str(&format!(",\"h\\u001b[31m\":\"{changed}\""));
        for key in ["b", "c", "d", "e", "f", "g", "i", "j", "k", "l"] {
            doc.push_str(&format!(",\"{key}\":\"{changed}\""));
        }
        doc.push('}');
        doc
    };
    let base = devcontainer(&mut store, &build("old"));
    let head = devcontainer(&mut store, &build("new"));

    let rep = diff(&store, Some(tref(&base, "b1")), tref(&head, "h1"), db).expect("diff");
    let finding = autorun(&rep);
    assert_eq!(finding.message, SAME_COMMAND_MESSAGE);
    let snippet = finding.snippet.as_ref().expect("snippet").as_str();
    assert!(snippet.chars().count() <= MAX_SNIPPET_CHARS, "{snippet}");
    let names: Vec<&str> = snippet
        .strip_prefix("changed: ")
        .expect("prefix")
        .split(", ")
        .collect();
    assert_eq!(names.len(), 8, "{snippet}");
    assert!(names.iter().all(|n| n.chars().count() <= 64), "{names:?}");
    let expected_long: String = long_key.chars().take(64).collect();
    assert_eq!(names[0], expected_long);
    assert_eq!(&names[1..7], ["b", "c", "d", "e", "f", "g"]);
    assert_eq!(names[7], "h\\x1b[31m");
    assert!(control_key.contains('\u{1b}'));
    assert!(!snippet.contains('\u{1b}'), "{snippet:?}");
}

#[test]
fn whitespace_and_comment_only_change_keeps_todays_message() {
    let db = Db::embedded().expect("embedded db");
    let mut store = MemTreeStore::new();
    let base = devcontainer(&mut store, r#"{"postCreateCommand":"echo synvak-fixture"}"#);
    let head = devcontainer(
        &mut store,
        "{\n  // reformatted only\n  \"postCreateCommand\" : \"echo synvak-fixture\",\n}\n",
    );

    let rep = diff(&store, Some(tref(&base, "b1")), tref(&head, "h1"), db).expect("diff");
    let finding = autorun(&rep);
    assert_eq!(finding.message, TODAY_MESSAGE);
    assert!(finding.snippet.is_none());
}
