//! First head excerpt that a base tree did not have (ADR-0009).

use std::collections::BTreeSet;

use crate::finding::CommandMark;
use crate::parsers::{JsonNode, JsonValue};

/// Picks the first head excerpt whose text base never selected, so an added
/// command is named instead of the unchanged one that appears first.
pub(super) fn changed_excerpt(base: &[CommandMark], head: &[CommandMark]) -> Option<CommandMark> {
    let base_texts: BTreeSet<&str> = base.iter().map(|mark| mark.text.as_str()).collect();
    head.iter()
        .find(|mark| !base_texts.contains(mark.text.as_str()))
        .map(|mark| CommandMark {
            text: mark.text.clone(),
            more: u32::try_from(head.len().saturating_sub(1)).unwrap_or(u32::MAX),
            cut: mark.cut,
        })
}

/// Canonical encoding of one selected JSON value; `None` when a number is present.
pub(super) fn encode_value(node: &JsonNode, out: &mut Vec<u8>) -> Option<()> {
    match &node.value {
        JsonValue::Null => out.push(0),
        JsonValue::Bool(b) => out.extend_from_slice(&[1, u8::from(*b)]),
        JsonValue::Int(i) => {
            out.push(2);
            out.extend_from_slice(&i.to_le_bytes());
        }
        // `JsonValue::Number` is never equal (ADR-0006 determinism; no floats).
        JsonValue::Number => return None,
        JsonValue::Str(s) => {
            out.push(4);
            out.extend_from_slice(&(s.len() as u64).to_le_bytes());
            out.extend_from_slice(s.as_bytes());
        }
        JsonValue::Array(items) => {
            out.push(5);
            out.extend_from_slice(&(items.len() as u64).to_le_bytes());
            for item in items {
                encode_value(item, out)?;
            }
        }
        JsonValue::Object(entries) => {
            out.push(6);
            out.extend_from_slice(&(entries.len() as u64).to_le_bytes());
            for entry in entries {
                let key = entry.key.as_bytes();
                out.extend_from_slice(&(key.len() as u64).to_le_bytes());
                out.extend_from_slice(key);
                encode_value(&entry.value, out)?;
            }
        }
    }
    Some(())
}
