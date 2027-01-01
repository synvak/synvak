//! Selects the command excerpts a matched database entry runs (ADR-0009).

use synvak_db::schema::Entry;

use self::collect::{Collector, walk};
use crate::finding::CommandMark;
use crate::parsers::JsonNode;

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
    extract_counted(entry, root).0
}

/// Same as [`extract`], also returning the steps consumed.
pub(crate) fn extract_counted(entry: &Entry, root: &JsonNode) -> (Option<CommandMark>, u32) {
    if entry.script_ref_fields.is_empty() {
        return (None, 0);
    }
    let mut collector = Collector::new(&entry.matchers);
    for op in operations(&entry.script_ref_fields) {
        match op {
            Op::Selector(selector) => walk(root, selector, 0, Target::Node, &mut collector),
            Op::Group(prefix) => walk(root, prefix, 0, Target::Group, &mut collector),
        }
        if collector.exhausted {
            break;
        }
    }
    let steps = MAX_COMMAND_WORK.saturating_sub(collector.remaining);
    let result = collector.first.map(|display| CommandMark {
        text: display.text,
        more: collector.extra,
        cut: display.cut,
    });
    (result, steps)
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
