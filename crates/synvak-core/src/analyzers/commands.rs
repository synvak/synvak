//! Selects the command excerpts a matched database entry runs (ADR-0009).

use std::collections::BTreeSet;

use synvak_db::schema::Entry;

use self::collect::{Collector, Item, walk};
use self::format::{Display, array_display, parts_display, plain_display};
use crate::finding::CommandMark;
use crate::parsers::{JsonNode, JsonValue};

mod collect;
mod format;
#[cfg(test)]
mod tests;

/// Maximum extraction steps spent per `(blob, entry)` run.
const MAX_COMMAND_WORK: u32 = 8_192;

pub(super) enum Op<'a> {
    Selector(&'a [String]),
    Group(&'a [String]),
}

#[derive(Clone, Copy)]
pub(super) enum Target {
    Node,
    Group,
}

/// Extracts the bounded excerpt for `entry` from parsed `root`.
pub(crate) fn extract(entry: &Entry, root: &JsonNode) -> Option<CommandMark> {
    summary(entry, root).0
}

/// Same as [`extract`], also returning the steps consumed.
#[cfg(test)]
pub(crate) fn extract_counted(entry: &Entry, root: &JsonNode) -> (Option<CommandMark>, u32) {
    summary(entry, root)
}

/// Extracts the first head excerpt whose selected item base did not have,
/// with separate work budgets per tree and a fresh one for the chosen item.
pub(crate) fn extract_first_new(
    entry: &Entry,
    head_root: &JsonNode,
    base_root: &JsonNode,
) -> Option<CommandMark> {
    if entry.script_ref_fields.is_empty() {
        return None;
    }
    let mut base = Collector::new(&entry.matchers);
    collect(entry, base_root, &mut base);
    let mut head = Collector::new(&entry.matchers);
    collect(entry, head_root, &mut head);
    let base_encodings: BTreeSet<Vec<u8>> = base.items.iter().map(encode_item).collect();
    let chosen = head
        .items
        .iter()
        .find(|item| !base_encodings.contains(&encode_item(item)))?;
    let mut remaining = MAX_COMMAND_WORK;
    let display = format_item(chosen, &mut remaining)?;
    Some(CommandMark {
        text: display.text,
        more: u32::try_from(head.items.len().saturating_sub(1)).unwrap_or(u32::MAX),
        cut: display.cut,
    })
}

fn summary(entry: &Entry, root: &JsonNode) -> (Option<CommandMark>, u32) {
    if entry.script_ref_fields.is_empty() {
        return (None, 0);
    }
    let mut collector = Collector::new(&entry.matchers);
    collect(entry, root, &mut collector);
    let steps = MAX_COMMAND_WORK.saturating_sub(collector.remaining);
    let result = collector.first.map(|display| CommandMark {
        text: display.text,
        more: collector.extra,
        cut: display.cut,
    });
    (result, steps)
}

fn collect<'x>(entry: &Entry, root: &'x JsonNode, collector: &mut Collector<'_, 'x>) {
    for op in operations(&entry.script_ref_fields) {
        match op {
            Op::Selector(selector) => walk(root, selector, 0, Target::Node, collector),
            Op::Group(prefix) => walk(root, prefix, 0, Target::Group, collector),
        }
        if collector.exhausted {
            break;
        }
    }
}

fn encode_item(item: &Item<'_>) -> Vec<u8> {
    let mut out = Vec::new();
    match item {
        Item::Plain(raw) => {
            out.push(0);
            push_bytes(&mut out, raw.as_bytes());
        }
        Item::Array(items) => {
            out.push(1);
            out.extend_from_slice(&(items.len() as u64).to_le_bytes());
            for item in *items {
                if let JsonValue::Str(raw) = &item.value {
                    push_bytes(&mut out, raw.as_bytes());
                } else {
                    out.push(0);
                }
            }
        }
        Item::Group { command, args } => {
            out.push(2);
            match command {
                Some(command) => {
                    out.push(1);
                    push_bytes(&mut out, command.as_bytes());
                }
                None => out.push(0),
            }
            out.extend_from_slice(&(args.len() as u64).to_le_bytes());
            for arg in args.iter() {
                push_bytes(&mut out, arg.as_bytes());
            }
        }
    }
    out
}

fn format_item(item: &Item<'_>, remaining: &mut u32) -> Option<Display> {
    match item {
        Item::Plain(raw) => plain_display(raw, remaining),
        Item::Array(items) => array_display(items, remaining),
        Item::Group { command, args } => parts_display(*command, args, remaining),
    }
}

fn push_bytes(out: &mut Vec<u8>, bytes: &[u8]) {
    out.extend_from_slice(&(bytes.len() as u64).to_le_bytes());
    out.extend_from_slice(bytes);
}

fn operations(fields: &[Vec<String>]) -> Vec<Op<'_>> {
    let mut ops = Vec::new();
    let mut groups: Vec<&[String]> = Vec::new();
    for selector in fields {
        if selector
            .iter()
            .any(|segment| segment == "env" || segment == "envFile")
        {
            continue;
        }
        if let Some(prefix) = command_prefix(selector) {
            if !groups.contains(&prefix) {
                groups.push(prefix);
                ops.push(Op::Group(prefix));
            }
            continue;
        }
        if selector.last().is_some_and(|segment| segment == "[]") {
            let base = &selector[..selector.len() - 1];
            if fields.iter().any(|other| other.as_slice() == base) {
                continue;
            }
        }
        ops.push(Op::Selector(selector.as_slice()));
    }
    ops
}

fn command_prefix(selector: &[String]) -> Option<&[String]> {
    let last = selector.last()?.as_str();
    if last == "command" {
        return Some(&selector[..selector.len() - 1]);
    }
    let len = selector.len();
    if len >= 2 && last == "[]" && selector[len - 2] == "args" {
        return Some(&selector[..len - 2]);
    }
    None
}
