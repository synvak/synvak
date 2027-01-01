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

/// Extracts every bounded excerpt `entry` selects in `root`, in document order.
///
/// Each mark carries `more = 0`; callers that show a single excerpt derive the
/// hidden count from the list length.
pub(crate) fn extract_all(entry: &Entry, root: &JsonNode) -> Vec<CommandMark> {
    run(entry, root)
        .0
        .into_iter()
        .map(|display| CommandMark {
            text: display.text,
            more: 0,
            cut: display.cut,
        })
        .collect()
}

/// Same as [`extract_all`], summarized as the first excerpt plus the hidden
/// count, also returning the steps consumed.
#[cfg(test)]
pub(crate) fn extract_counted(entry: &Entry, root: &JsonNode) -> (Option<CommandMark>, u32) {
    let (all, steps) = run(entry, root);
    let result = all.first().map(|display| CommandMark {
        text: display.text.clone(),
        more: count_beyond_first(all.len()),
        cut: display.cut,
    });
    (result, steps)
}

/// Summarizes every selected excerpt as the first one plus the hidden count.
pub(crate) fn summarize(all: &[CommandMark]) -> Option<CommandMark> {
    all.first().map(|first| CommandMark {
        text: first.text.clone(),
        more: count_beyond_first(all.len()),
        cut: first.cut,
    })
}

fn count_beyond_first(len: usize) -> u32 {
    u32::try_from(len.saturating_sub(1)).unwrap_or(u32::MAX)
}

fn run(entry: &Entry, root: &JsonNode) -> (Vec<format::Display>, u32) {
    if entry.script_ref_fields.is_empty() {
        return (Vec::new(), 0);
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
    (collector.all, steps)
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
