//! Work-accounting tests for command extraction (ADR-0009).

use synvak_db::Db;

use super::{MAX_COMMAND_WORK, extract_counted};
use crate::parsers::{JsonMode, parse_json};

#[test]
fn duplicate_commands_and_large_args_charge_bytes() {
    let db = Db::embedded().expect("db");
    let entry = db
        .entries()
        .iter()
        .find(|entry| entry.id == "agent.claude.mcp-servers")
        .expect("entry");
    let mut fields = String::from("\"command\":\" \"");
    for _ in 0..2500 {
        fields.push_str(",\"command\":\" \"");
    }
    fields.push_str(",\"args\":[\"");
    fields.push_str(&" ".repeat(900_000));
    fields.push_str("\"]");
    let text = format!(r#"{{"mcpServers":{{"s":{{{fields}}}}}}}"#);
    let doc = parse_json(text.as_bytes(), JsonMode::Json).expect("json");
    let (_, steps) = extract_counted(entry, &doc.root);
    assert_eq!(
        steps, MAX_COMMAND_WORK,
        "joining and blank collapsing must charge bytes and stop at the budget"
    );
}
