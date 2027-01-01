//! Budgeted traversal and collection for one database entry (ADR-0009).

use synvak_db::schema::Matcher;

use super::format::{Display, array_display, parts_display, parts_showable, plain_display};
use super::{MAX_COMMAND_WORK, Target};
use crate::analyzers::matcher::{has_key_name, is_non_null_non_empty, matches_any_literal};
use crate::parsers::{JsonNode, JsonValue};

pub(super) struct Collector<'a> {
    matchers: &'a [Matcher],
    pub(super) remaining: u32,
    pub(super) exhausted: bool,
    pub(super) first: Option<Display>,
    pub(super) extra: u32,
}

impl<'a> Collector<'a> {
    pub(super) fn new(matchers: &'a [Matcher]) -> Self {
        Self {
            matchers,
            remaining: MAX_COMMAND_WORK,
            exhausted: false,
            first: None,
            extra: 0,
        }
    }

    fn spend(&mut self, steps: u32) -> bool {
        if self.remaining < steps {
            self.remaining = 0;
            self.exhausted = true;
            return false;
        }
        self.remaining -= steps;
        true
    }

    fn push_plain(&mut self, raw: &str) {
        if self.first.is_none() {
            if let Some(display) = plain_display(raw, &mut self.remaining) {
                self.first = Some(display);
            }
            if self.remaining == 0 {
                self.exhausted = true;
            }
        } else if parts_showable(Some(raw), &[], &mut self.remaining) {
            self.extra = self.extra.saturating_add(1);
        } else if self.remaining == 0 {
            self.exhausted = true;
        }
    }

    fn push_array(&mut self, items: &[JsonNode]) {
        if items.is_empty() {
            return;
        }
        let mut all_strings = true;
        for item in items {
            if !self.spend(1) {
                return;
            }
            if !matches!(item.value, JsonValue::Str(_)) {
                all_strings = false;
            }
        }
        if !all_strings {
            return;
        }
        if self.first.is_none() {
            if let Some(display) = array_display(items, &mut self.remaining) {
                self.first = Some(display);
            } else if self.remaining == 0 {
                self.exhausted = true;
            }
        } else {
            self.extra = self.extra.saturating_add(1);
        }
    }

    fn push_node(&mut self, node: &JsonNode) {
        match &node.value {
            JsonValue::Str(s) => self.push_plain(s),
            JsonValue::Array(items) => self.push_array(items),
            _ => {}
        }
    }

    fn push_group(&mut self, node: &JsonNode) {
        let JsonValue::Object(entries) = &node.value else {
            return;
        };
        let mut args: Vec<&str> = Vec::new();
        for entry in entries.iter().filter(|entry| entry.key == "args") {
            if !self.spend(1) {
                return;
            }
            match &entry.value.value {
                JsonValue::Str(s) => args.push(s.as_str()),
                JsonValue::Array(items) => {
                    let start = args.len();
                    let mut valid = true;
                    for item in items {
                        if !self.spend(1) {
                            return;
                        }
                        match &item.value {
                            JsonValue::Str(s) if valid => args.push(s.as_str()),
                            JsonValue::Str(_) => {}
                            _ => valid = false,
                        }
                    }
                    if !valid {
                        args.truncate(start);
                    }
                }
                _ => {}
            }
        }
        let mut found_command = false;
        for entry in entries.iter().filter(|entry| entry.key == "command") {
            if !self.spend(1) {
                return;
            }
            if let JsonValue::Str(command) = &entry.value.value {
                found_command = true;
                self.push_group_item(Some(command), &args);
                if self.exhausted {
                    return;
                }
            }
        }
        if !found_command && !args.is_empty() {
            self.push_group_item(None, &args);
        }
    }

    fn push_group_item(&mut self, command: Option<&str>, args: &[&str]) {
        if self.first.is_none() {
            if let Some(display) = parts_display(command, args, &mut self.remaining) {
                self.first = Some(display);
            }
            if self.remaining == 0 {
                self.exhausted = true;
            }
        } else if parts_showable(command, args, &mut self.remaining) {
            self.extra = self.extra.saturating_add(1);
            if self.remaining == 0 {
                self.exhausted = true;
            }
        } else if self.remaining == 0 {
            self.exhausted = true;
        }
    }
}

pub(super) fn walk(
    node: &JsonNode,
    selector: &[String],
    used: usize,
    target: Target,
    collector: &mut Collector<'_>,
) {
    if !collector.spend(1) {
        return;
    }
    let Some(segment) = selector.get(used) else {
        match target {
            Target::Node => collector.push_node(node),
            Target::Group => collector.push_group(node),
        }
        return;
    };
    match (segment.as_str(), &node.value) {
        ("[]", JsonValue::Array(items)) => {
            let prefix = &selector[..=used];
            for item in items {
                if !collector.spend(1) {
                    return;
                }
                let allowed = allowed(collector.matchers, prefix, item, &mut collector.remaining);
                if collector.remaining == 0 {
                    collector.exhausted = true;
                    return;
                }
                if allowed {
                    walk(item, selector, used + 1, target, collector);
                }
                if collector.exhausted {
                    return;
                }
            }
        }
        ("*", JsonValue::Object(entries)) => {
            let prefix = &selector[..=used];
            for entry in entries {
                if !collector.spend(1) {
                    return;
                }
                let allowed = allowed(
                    collector.matchers,
                    prefix,
                    &entry.value,
                    &mut collector.remaining,
                );
                if collector.remaining == 0 {
                    collector.exhausted = true;
                    return;
                }
                if allowed {
                    walk(&entry.value, selector, used + 1, target, collector);
                }
                if collector.exhausted {
                    return;
                }
            }
        }
        (key, JsonValue::Object(entries)) => {
            for entry in entries.iter().filter(|entry| entry.key == key) {
                if !collector.spend(1) {
                    return;
                }
                walk(&entry.value, selector, used + 1, target, collector);
                if collector.exhausted {
                    return;
                }
            }
        }
        _ => {}
    }
}

fn allowed(matchers: &[Matcher], prefix: &[String], node: &JsonNode, remaining: &mut u32) -> bool {
    let mut constrained = false;
    for matcher in matchers {
        let Some(selector) = matcher_selector(matcher) else {
            continue;
        };
        if selector.len() < prefix.len() || !selector.starts_with(prefix) {
            continue;
        }
        constrained = true;
        if *remaining == 0 {
            return false;
        }
        let rest = &selector[prefix.len()..];
        if matches_tail(matcher, rest, node, remaining) {
            return true;
        }
    }
    !constrained
}

fn matcher_selector(matcher: &Matcher) -> Option<&[String]> {
    match matcher {
        Matcher::FilePresence {} => None,
        Matcher::KeyExists { selector }
        | Matcher::KeyEquals { selector, .. }
        | Matcher::KeyNameMatches { selector, .. } => Some(selector),
    }
}

fn matches_tail(
    matcher: &Matcher,
    selector: &[String],
    node: &JsonNode,
    remaining: &mut u32,
) -> bool {
    match matcher {
        Matcher::FilePresence {} => false,
        Matcher::KeyExists { .. } => {
            any_selected_budget(node, selector, is_non_null_non_empty, remaining)
        }
        Matcher::KeyEquals {
            values,
            ignore_ascii_case,
            ..
        } => any_selected_budget(
            node,
            selector,
            |n| matches_any_literal(n, values, *ignore_ascii_case),
            remaining,
        ),
        Matcher::KeyNameMatches { names, .. } => {
            any_selected_budget(node, selector, |n| has_key_name(n, names), remaining)
        }
    }
}

fn any_selected_budget<F>(
    node: &JsonNode,
    selector: &[String],
    pred: F,
    remaining: &mut u32,
) -> bool
where
    F: Fn(&JsonNode) -> bool + Copy,
{
    if *remaining == 0 {
        return false;
    }
    *remaining -= 1;
    let Some((seg, rest)) = selector.split_first() else {
        return pred(node);
    };
    match (seg.as_str(), &node.value) {
        ("[]", JsonValue::Array(items)) => items
            .iter()
            .any(|item| any_selected_budget(item, rest, pred, remaining)),
        ("*", JsonValue::Object(entries)) => entries
            .iter()
            .any(|entry| any_selected_budget(&entry.value, rest, pred, remaining)),
        (key, JsonValue::Object(entries)) => entries
            .iter()
            .filter(|entry| entry.key == key)
            .any(|entry| any_selected_budget(&entry.value, rest, pred, remaining)),
        _ => false,
    }
}
