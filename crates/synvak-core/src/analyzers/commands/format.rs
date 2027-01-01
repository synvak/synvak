//! Budgeted formatting and escaping helpers for command excerpts (ADR-0009).

use crate::escape::EscapedText;
use crate::output::MAX_SNIPPET_CHARS;
use crate::parsers::{JsonNode, JsonValue};

#[derive(Clone)]
pub(super) struct Display {
    pub(super) text: EscapedText,
    pub(super) cut: bool,
}

pub(super) fn plain_display(raw: &str, remaining: &mut u32) -> Option<Display> {
    let collapsed = collapse_str(raw, remaining, MAX_SNIPPET_CHARS);
    render(collapsed, true)
}

pub(super) fn parts_display(
    command: Option<&str>,
    args: &[&str],
    remaining: &mut u32,
) -> Option<Display> {
    let mut collapser = Collapser::new(remaining, MAX_SNIPPET_CHARS);
    let mut started = false;
    if let Some(command) = command
        && !command.is_empty()
    {
        started = true;
        feed_str(&mut collapser, command);
    }
    if !collapser.exhausted && !collapser.truncated {
        for arg in args {
            if arg.is_empty() {
                continue;
            }
            if started && !collapser.feed(' ') {
                break;
            }
            started = true;
            feed_str(&mut collapser, arg);
            if collapser.exhausted || collapser.truncated {
                break;
            }
        }
    }
    render(collapser.finish(), true)
}

pub(super) fn plain_showable(raw: &str, remaining: &mut u32) -> bool {
    for ch in raw.chars() {
        if !charge(remaining, ch.len_utf8()) {
            return false;
        }
        if !is_collapsible_blank(ch) && !ch.is_ascii_whitespace() {
            return true;
        }
    }
    false
}

pub(super) fn parts_showable(command: Option<&str>, args: &[&str], remaining: &mut u32) -> bool {
    if let Some(command) = command
        && plain_showable(command, remaining)
    {
        return true;
    }
    args.iter().any(|arg| plain_showable(arg, remaining))
}

pub(super) fn array_display(items: &[JsonNode], remaining: &mut u32) -> Option<Display> {
    if items.is_empty() {
        return None;
    }
    let mut out = String::from("[");
    let mut cut_extra = false;
    for (index, item) in items.iter().enumerate() {
        let JsonValue::Str(raw) = &item.value else {
            return None;
        };
        if index > 0 {
            if !charge(remaining, 2) {
                return None;
            }
            out.push_str(", ");
        }
        let collapsed = collapse_str(raw, remaining, MAX_SNIPPET_CHARS);
        cut_extra |= collapsed.changed || collapsed.truncated;
        out.push_str(&json_quote(&escape(&collapsed.text)));
        if collapsed.exhausted {
            if out.len() == 1 {
                return None;
            }
            cut_extra = true;
            break;
        }
        if out.chars().count() > MAX_SNIPPET_CHARS {
            cut_extra = true;
            break;
        }
    }
    out.push(']');
    let too_long = out.chars().count() > MAX_SNIPPET_CHARS;
    let cut = cut_extra || too_long;
    let text = EscapedText::from_safe_escaped(out).bounded(MAX_SNIPPET_CHARS);
    Some(Display { text, cut })
}

fn render(collapsed: Collapse, quote_json: bool) -> Option<Display> {
    if !has_content(&collapsed.text) {
        return None;
    }
    let escaped = escape(&collapsed.text);
    let rendered = if quote_json && starts_json_like(&collapsed.text) {
        json_quote(&escaped)
    } else {
        escaped
    };
    let too_long = rendered.chars().count() > MAX_SNIPPET_CHARS;
    let cut = collapsed.changed || collapsed.truncated || collapsed.exhausted || too_long;
    let text = EscapedText::from_safe_escaped(rendered).bounded(MAX_SNIPPET_CHARS);
    Some(Display { text, cut })
}

struct Collapse {
    text: String,
    changed: bool,
    truncated: bool,
    exhausted: bool,
}

struct Collapser<'a> {
    remaining: &'a mut u32,
    out: String,
    run_count: usize,
    run_small: String,
    changed: bool,
    truncated: bool,
    exhausted: bool,
    limit: usize,
}

impl<'a> Collapser<'a> {
    fn new(remaining: &'a mut u32, limit: usize) -> Self {
        Self {
            remaining,
            out: String::new(),
            run_count: 0,
            run_small: String::new(),
            changed: false,
            truncated: false,
            exhausted: false,
            limit,
        }
    }

    fn feed(&mut self, ch: char) -> bool {
        if !charge(self.remaining, ch.len_utf8()) {
            self.exhausted = true;
            return false;
        }
        if is_collapsible_blank(ch) {
            self.run_count += 1;
            if self.run_count <= 2 {
                self.run_small.push(ch);
            }
            return true;
        }
        if !self.flush_run() {
            return false;
        }
        self.out.push(ch);
        self.check_limit()
    }

    fn flush_run(&mut self) -> bool {
        if self.run_count >= 3 {
            self.out.push(' ');
            self.changed = true;
        } else {
            self.out.push_str(&self.run_small);
        }
        self.run_count = 0;
        self.run_small.clear();
        self.check_limit()
    }

    fn check_limit(&mut self) -> bool {
        if self.out.chars().count() > self.limit {
            self.truncated = true;
            false
        } else {
            true
        }
    }

    fn finish(mut self) -> Collapse {
        self.flush_run();
        Collapse {
            text: self.out,
            changed: self.changed,
            truncated: self.truncated,
            exhausted: self.exhausted,
        }
    }
}

fn collapse_str(raw: &str, remaining: &mut u32, limit: usize) -> Collapse {
    let mut collapser = Collapser::new(remaining, limit);
    feed_str(&mut collapser, raw);
    collapser.finish()
}

fn feed_str(collapser: &mut Collapser<'_>, raw: &str) {
    for ch in raw.chars() {
        if !collapser.feed(ch) {
            break;
        }
    }
}

fn charge(remaining: &mut u32, bytes: usize) -> bool {
    let bytes = u32::try_from(bytes).unwrap_or(u32::MAX);
    if *remaining < bytes {
        *remaining = 0;
        return false;
    }
    *remaining -= bytes;
    true
}

fn escape(s: &str) -> String {
    EscapedText::from_untrusted(s.as_bytes())
        .as_str()
        .to_owned()
}

fn json_quote(escaped: &str) -> String {
    let mut out = String::with_capacity(escaped.len() + 2);
    out.push('"');
    for ch in escaped.chars() {
        if ch == '"' {
            out.push_str("\\\"");
        } else {
            out.push(ch);
        }
    }
    out.push('"');
    out
}

fn starts_json_like(s: &str) -> bool {
    s.chars()
        .find(|ch| !is_collapsible_blank(*ch) && !ch.is_ascii_whitespace())
        .is_some_and(|ch| ch == '[' || ch == '"')
}

fn has_content(s: &str) -> bool {
    s.chars()
        .any(|ch| !is_collapsible_blank(ch) && !ch.is_ascii_whitespace())
}

fn is_collapsible_blank(ch: char) -> bool {
    ch == ' '
        || ch == '\u{00A0}'
        || ch == '\u{1680}'
        || ('\u{2000}'..='\u{200A}').contains(&ch)
        || ch == '\u{205F}'
        || ch == '\u{2800}'
        || ch == '\u{3000}'
}
