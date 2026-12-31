//! Conversion of validated entries into canonical JSON values (ADR-0005).
//!
//! Field names match the TOML authoring names so consumers see one vocabulary.
//! Rules: `None` is omitted, lists are always present, `platforms` is sorted
//! (a set), and `paths`, `tools`, matchers, and evidence keep authored order.

use std::collections::BTreeMap;

use crate::canonical::Json;
use crate::schema::{
    Effect, Entry, Evidence, EvidenceKind, ExecutionContext, Format, Gate, Literal, Matcher,
    Platform, Status, Tool, Trigger,
};

type Obj = BTreeMap<&'static str, Json>;

fn s(value: &str) -> Json {
    Json::Str(value.to_owned())
}

fn strs(values: &[String]) -> Json {
    Json::Arr(values.iter().map(|v| s(v)).collect())
}

fn opt(obj: &mut Obj, key: &'static str, value: Option<&String>) {
    if let Some(v) = value {
        obj.insert(key, s(v));
    }
}

impl Entry {
    /// Returns this entry in the canonical form it takes inside
    /// `synvak-db.json`, so other outputs never re-derive its string tables.
    #[must_use]
    pub fn to_canonical_json(&self) -> Json {
        entry(self)
    }
}

pub(crate) fn entry(e: &Entry) -> Json {
    let mut platforms: Vec<Platform> = e.platforms.clone();
    platforms.sort();

    let mut o = Obj::new();
    o.insert("id", s(&e.id));
    o.insert("status", s(status(e.status)));
    o.insert("title", s(&e.title));
    o.insert("description", s(&e.description));
    o.insert("effect", s(effect(e.effect)));
    o.insert("format", s(format(e.format)));
    o.insert("execution_context", s(context(e.execution_context)));
    o.insert(
        "platforms",
        Json::Arr(platforms.into_iter().map(|p| s(platform(p))).collect()),
    );
    o.insert("paths", strs(&e.paths));
    o.insert("case_sensitive", Json::Bool(e.case_sensitive));
    o.insert("tools", Json::Arr(e.tools.iter().map(tool).collect()));
    o.insert("match", Json::Arr(e.matchers.iter().map(matcher).collect()));
    o.insert(
        "script_ref_fields",
        Json::Arr(e.script_ref_fields.iter().map(|f| strs(f)).collect()),
    );
    opt(&mut o, "builtin", e.builtin.as_ref());
    opt(&mut o, "detection_notes", e.detection_notes.as_ref());
    opt(&mut o, "until", e.until.as_ref());
    opt(&mut o, "superseded_by", e.superseded_by.as_ref());
    o.insert(
        "evidence",
        Json::Arr(e.evidence.iter().map(evidence).collect()),
    );
    Json::Obj(o)
}

fn tool(t: &Tool) -> Json {
    let mut o = Obj::new();
    o.insert("name", s(&t.name));
    o.insert("trigger", s(trigger(t.trigger)));
    o.insert("gate", s(gate(t.gate)));
    opt(&mut o, "since", t.since.as_ref());
    opt(&mut o, "until", t.until.as_ref());
    Json::Obj(o)
}

fn matcher(m: &Matcher) -> Json {
    let mut o = Obj::new();
    let kind = match m {
        Matcher::FilePresence {} => "file_presence",
        Matcher::KeyExists { selector } => {
            o.insert("selector", strs(selector));
            "key_exists"
        }
        Matcher::KeyEquals {
            selector,
            values,
            ignore_ascii_case,
        } => {
            o.insert("selector", strs(selector));
            o.insert("values", Json::Arr(values.iter().map(literal).collect()));
            if *ignore_ascii_case {
                o.insert("ignore_ascii_case", Json::Bool(true));
            }
            "key_equals"
        }
        Matcher::KeyNameMatches { selector, names } => {
            o.insert("selector", strs(selector));
            o.insert("names", strs(names));
            "key_name_matches"
        }
    };
    o.insert("kind", s(kind));
    Json::Obj(o)
}

fn literal(l: &Literal) -> Json {
    match l {
        Literal::Bool(b) => Json::Bool(*b),
        Literal::Int(n) => Json::Int(*n),
        Literal::Str(v) => s(v),
    }
}

fn evidence(ev: &Evidence) -> Json {
    let mut o = Obj::new();
    o.insert("url", s(&ev.url));
    o.insert("kind", s(evidence_kind(ev.kind)));
    o.insert("checked_at", s(&ev.checked_at));
    opt(&mut o, "archive_url", ev.archive_url.as_ref());
    Json::Obj(o)
}

// Explicit string tables instead of serde serialization keep the canonical
// output independent of derive behavior and of any future serde renames.
const fn status(v: Status) -> &'static str {
    match v {
        Status::Active => "active",
        Status::Historical => "historical",
        Status::Deprecated => "deprecated",
    }
}

const fn format(v: Format) -> &'static str {
    match v {
        Format::Json => "json",
        Format::Jsonc => "jsonc",
        Format::Yaml => "yaml",
        Format::Toml => "toml",
        Format::Ini => "ini",
        Format::Text => "text",
        Format::Binary => "binary",
    }
}

const fn context(v: ExecutionContext) -> &'static str {
    match v {
        ExecutionContext::Host => "host",
        ExecutionContext::Container => "container",
        ExecutionContext::Sandbox => "sandbox",
    }
}

const fn effect(v: Effect) -> &'static str {
    match v {
        Effect::DirectExecution => "direct_execution",
        Effect::AgentInstruction => "agent_instruction",
    }
}

const fn platform(v: Platform) -> &'static str {
    match v {
        Platform::Linux => "linux",
        Platform::Macos => "macos",
        Platform::Windows => "windows",
    }
}

const fn trigger(v: Trigger) -> &'static str {
    match v {
        Trigger::Auto => "auto",
        Trigger::AutoAfterConsent => "auto_after_consent",
        Trigger::ConventionalCommand => "conventional_command",
    }
}

const fn gate(v: Gate) -> &'static str {
    match v {
        Gate::None => "none",
        Gate::Prompt => "prompt",
        Gate::Trust => "trust",
        Gate::OptIn => "opt_in",
    }
}

const fn evidence_kind(v: EvidenceKind) -> &'static str {
    match v {
        EvidenceKind::OfficialDoc => "official_doc",
        EvidenceKind::Advisory => "advisory",
        EvidenceKind::Cve => "cve",
        EvidenceKind::SourceCode => "source_code",
        EvidenceKind::Incident => "incident",
    }
}
