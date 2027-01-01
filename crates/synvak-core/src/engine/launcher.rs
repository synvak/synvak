//! Clearer messages for changed JSON launcher configs whose command is unchanged.
//! Untrusted field names reach only the escaped `snippet`, never `message`.

use std::collections::{BTreeMap, BTreeSet};
use std::rc::Rc;

use synvak_db::Db;
use synvak_db::schema::{Entry, Format, Matcher};

use crate::analyzers::budget::{CachedJson, JsonCache};
use crate::analyzers::signals::SVK_AUTORUN_MATCH;
use crate::analyzers::snapshot::TreeSnapshot;
use crate::escape::EscapedText;
use crate::finding::Finding;
use crate::git::TreeStore;
use crate::parsers::{JsonDocument, JsonMode, JsonNode, JsonValue};

/// Static message for a launcher whose command did not change.
pub(super) const SAME_COMMAND_MESSAGE: &str =
    "the launcher command is the same; other fields changed";

const MAX_CHANGED_FIELDS: usize = 8;
const MAX_FIELD_CHARS: usize = 64;

type Encoded = Option<Rc<Vec<u8>>>;

/// Explains changed JSON launcher findings using both trees and their JSON caches.
pub(super) struct Launcher<'a, S: TreeStore> {
    store: &'a S,
    base: &'a TreeSnapshot<S::Id>,
    head: &'a TreeSnapshot<S::Id>,
    db: &'a Db,
    head_cache: &'a mut JsonCache<S::Id>,
    base_cache: &'a mut JsonCache<S::Id>,
    /// `(blob, entry)` encoding of selected values; `None` when a number is present.
    encodings: BTreeMap<(S::Id, String), Encoded>,
    /// `(head blob, base blob, entry)` changed-fields snippet.
    snippets: BTreeMap<(S::Id, S::Id, String), Option<EscapedText>>,
}

impl<'a, S: TreeStore> Launcher<'a, S> {
    pub(super) const fn new(
        store: &'a S,
        base: &'a TreeSnapshot<S::Id>,
        head: &'a TreeSnapshot<S::Id>,
        db: &'a Db,
        head_cache: &'a mut JsonCache<S::Id>,
        base_cache: &'a mut JsonCache<S::Id>,
    ) -> Self {
        Self {
            store,
            base,
            head,
            db,
            head_cache,
            base_cache,
            encodings: BTreeMap::new(),
            snippets: BTreeMap::new(),
        }
    }

    /// Returns `finding` unchanged unless the same JSON launcher command changed
    /// only other top-level fields between base and head.
    pub(super) fn explain(&mut self, finding: Finding) -> Finding {
        if finding.signal_id.as_str() != SVK_AUTORUN_MATCH {
            return finding;
        }
        let Some(entry_id) = finding.db_entry_id.as_deref() else {
            return finding;
        };
        let Some(entry) = self.db.entries().iter().find(|e| e.id == entry_id) else {
            return finding;
        };
        if !matches!(entry.format, Format::Json | Format::Jsonc) {
            return finding;
        }
        let mode = if entry.format == Format::Jsonc {
            JsonMode::Jsonc
        } else {
            JsonMode::Json
        };
        let (Some(head_entry), Some(base_entry)) = (
            self.head.entry(&finding.path),
            self.base.entry(&finding.path),
        ) else {
            return finding;
        };
        if !head_entry.kind.is_checkout_file()
            || !base_entry.kind.is_checkout_file()
            || head_entry.id == base_entry.id
        {
            return finding;
        }
        let (Some(head_doc), Some(base_doc)) = (
            self.parsed(&head_entry.id, mode, entry, true),
            self.parsed(&base_entry.id, mode, entry, false),
        ) else {
            return finding;
        };
        // Duplicate keys and unreadable files keep today's messaging.
        if !head_doc.duplicates.is_empty() || !base_doc.duplicates.is_empty() {
            return finding;
        }
        let head_enc = self.cached_enc(&head_entry.id, &head_doc, entry);
        let base_enc = self.cached_enc(&base_entry.id, &base_doc, entry);
        let (Some(head_enc), Some(base_enc)) = (head_enc, base_enc) else {
            return finding;
        };
        if head_enc != base_enc {
            return finding;
        }
        let Some(snippet) = self.cached_snippet(
            &head_entry.id,
            &base_entry.id,
            &entry.id,
            &base_doc.root,
            &head_doc.root,
        ) else {
            return finding;
        };
        Finding {
            message: SAME_COMMAND_MESSAGE,
            snippet: Some(snippet),
            command: None,
            ..finding
        }
    }

    fn parsed(
        &mut self,
        id: &S::Id,
        mode: JsonMode,
        entry: &Entry,
        is_head: bool,
    ) -> Option<Rc<JsonDocument>> {
        if entry.matchers.is_empty() {
            return None;
        }
        let cache = if is_head {
            &mut *self.head_cache
        } else {
            &mut *self.base_cache
        };
        match cache.get_or_parse(self.store, id, mode).ok()? {
            CachedJson::Parsed(doc) => Some(doc),
            _ => None,
        }
    }
    fn cached_enc(&mut self, id: &S::Id, doc: &JsonDocument, entry: &Entry) -> Encoded {
        let key = (id.clone(), entry.id.clone());
        self.encodings
            .entry(key)
            .or_insert_with(|| selected_encoding(doc, entry).map(Rc::new))
            .clone()
    }
    fn cached_snippet(
        &mut self,
        head_id: &S::Id,
        base_id: &S::Id,
        entry_id: &str,
        base: &JsonNode,
        head: &JsonNode,
    ) -> Option<EscapedText> {
        let key = (head_id.clone(), base_id.clone(), entry_id.to_owned());
        self.snippets
            .entry(key)
            .or_insert_with(|| changed_snippet(base, head))
            .clone()
    }
}

/// Canonical encoding of exact selector values; whole document when no such paths
/// exist or a path starts with `[]`/`*`. `None` when a number is selected.
fn selected_encoding(doc: &JsonDocument, entry: &Entry) -> Option<Vec<u8>> {
    let paths: Vec<&[String]> = entry
        .matchers
        .iter()
        .filter_map(|m| match m {
            Matcher::FilePresence {} => None,
            Matcher::KeyExists { selector }
            | Matcher::KeyEquals { selector, .. }
            | Matcher::KeyNameMatches { selector, .. } => Some(selector.as_slice()),
        })
        .chain(entry.script_ref_fields.iter().map(Vec::as_slice))
        .collect();
    let whole = paths.is_empty()
        || paths
            .iter()
            .any(|p| matches!(p.first().map(String::as_str), Some("[]" | "*")));
    let mut out = Vec::new();
    if whole {
        encode_value(&doc.root, &mut out)?;
        return Some(out);
    }
    for path in paths {
        let mut matches = Vec::new();
        collect_selected(&doc.root, path, &mut matches);
        out.extend_from_slice(&(matches.len() as u64).to_le_bytes());
        for node in matches {
            encode_value(node, &mut out)?;
        }
    }
    Some(out)
}

fn collect_selected<'a>(node: &'a JsonNode, selector: &[String], out: &mut Vec<&'a JsonNode>) {
    let Some((seg, rest)) = selector.split_first() else {
        out.push(node);
        return;
    };
    match (seg.as_str(), &node.value) {
        ("[]", JsonValue::Array(items)) => {
            for item in items {
                collect_selected(item, rest, out);
            }
        }
        ("*", JsonValue::Object(entries)) => {
            for entry in entries {
                collect_selected(&entry.value, rest, out);
            }
        }
        (key, JsonValue::Object(entries)) => {
            for entry in entries.iter().filter(|e| e.key == key) {
                collect_selected(&entry.value, rest, out);
            }
        }
        _ => {}
    }
}

fn encode_value(node: &JsonNode, out: &mut Vec<u8>) -> Option<()> {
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

/// Bounded escaped snippet naming changed top-level keys without cloning them.
fn changed_snippet(base: &JsonNode, head: &JsonNode) -> Option<EscapedText> {
    let (JsonValue::Object(base_entries), JsonValue::Object(head_entries)) =
        (&base.value, &head.value)
    else {
        return None;
    };
    let base_map: BTreeMap<&str, &JsonNode> = base_entries
        .iter()
        .map(|e| (e.key.as_str(), &e.value))
        .collect();
    let head_map: BTreeMap<&str, &JsonNode> = head_entries
        .iter()
        .map(|e| (e.key.as_str(), &e.value))
        .collect();
    let keys: BTreeSet<&str> = base_map.keys().chain(head_map.keys()).copied().collect();
    let mut buf = String::from("changed: ");
    let mut count = 0usize;
    for key in keys {
        let same = match (base_map.get(key), head_map.get(key)) {
            (Some(b), Some(h)) => compare_json(b, h)?,
            _ => false,
        };
        if same {
            continue;
        }
        if count > 0 {
            buf.push_str(", ");
        }
        buf.extend(key.chars().take(MAX_FIELD_CHARS));
        count += 1;
        if count == MAX_CHANGED_FIELDS {
            break;
        }
    }
    if count == 0 {
        return None;
    }
    Some(EscapedText::from_untrusted_snippet(buf.as_bytes()))
}

/// `Some(true)` equal, `Some(false)` different, `None` for unprovable number cases.
fn compare_json(a: &JsonNode, b: &JsonNode) -> Option<bool> {
    match (&a.value, &b.value) {
        (JsonValue::Null, JsonValue::Null) => Some(true),
        (JsonValue::Bool(x), JsonValue::Bool(y)) => Some(x == y),
        (JsonValue::Int(x), JsonValue::Int(y)) => Some(x == y),
        (JsonValue::Str(x), JsonValue::Str(y)) => Some(x == y),
        (JsonValue::Number, JsonValue::Number) => None,
        (JsonValue::Number, _) | (_, JsonValue::Number) => Some(false),
        (JsonValue::Array(x), JsonValue::Array(y)) => {
            if x.len() != y.len() {
                return Some(false);
            }
            let mut unknown = false;
            for (i, j) in x.iter().zip(y) {
                match compare_json(i, j) {
                    Some(false) => return Some(false),
                    None => unknown = true,
                    Some(true) => {}
                }
            }
            if unknown { None } else { Some(true) }
        }
        (JsonValue::Object(x), JsonValue::Object(y)) => {
            if x.len() != y.len() {
                return Some(false);
            }
            let mut unknown = false;
            for (p, q) in x.iter().zip(y) {
                if p.key != q.key {
                    return Some(false);
                }
                match compare_json(&p.value, &q.value) {
                    Some(false) => return Some(false),
                    None => unknown = true,
                    Some(true) => {}
                }
            }
            if unknown { None } else { Some(true) }
        }
        _ => Some(false),
    }
}
