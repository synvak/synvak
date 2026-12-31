//! `db/schema/v1` entry types (ADR-0005).
//!
//! Every struct uses `deny_unknown_fields` so a typo in an entry file fails
//! the build instead of being silently ignored; these types are the schema.

use serde::Deserialize;

/// One trigger mechanism authored in `db/entries/<category>/<id>.toml`.
#[derive(Clone, Debug, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Entry {
    /// Immutable `<category>.<tool_or_ecosystem>.<mechanism>` identifier.
    pub id: String,
    /// Lifecycle status.
    pub status: Status,
    /// Short human-readable title.
    pub title: String,
    /// Factual description of what executes or which trust expands.
    pub description: String,
    /// File format of the matched paths.
    pub format: Format,
    /// Where the triggered code runs.
    pub execution_context: ExecutionContext,
    /// Whether the matched file executes code directly or only instructs an AI agent.
    #[serde(default)]
    pub effect: Effect,
    /// Platforms where the mechanism applies (a set; order is irrelevant).
    pub platforms: Vec<Platform>,
    /// Ordered closed-grammar globs; order reflects tool precedence.
    pub paths: Vec<String>,
    /// Glob matching is ASCII case-insensitive unless set to `true`.
    #[serde(default)]
    pub case_sensitive: bool,
    /// Per-tool trigger behavior; order is preserved.
    pub tools: Vec<Tool>,
    /// Declarative matchers; the entry matches when any matcher matches.
    #[serde(default, rename = "match")]
    pub matchers: Vec<Matcher>,
    /// Selector paths scanned for local script indirection (X25).
    #[serde(default)]
    pub script_ref_fields: Vec<Vec<String>>,
    /// Name of an engine builtin used when declarative matching is insufficient.
    pub builtin: Option<String>,
    /// Free-text notes for external consumers; required with `builtin`.
    pub detection_notes: Option<String>,
    /// Last tool version with this behavior; required for `historical`.
    pub until: Option<String>,
    /// Replacement entry id; required for `deprecated`.
    pub superseded_by: Option<String>,
    /// Primary evidence (at least one).
    pub evidence: Vec<Evidence>,
}

/// Entry lifecycle status.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Status {
    /// Behavior exists in current tool versions.
    Active,
    /// Behavior was removed upstream (`until` required).
    Historical,
    /// Entry replaced by another one (`superseded_by` required).
    Deprecated,
}

/// File format of the matched paths.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Format {
    /// Strict JSON.
    Json,
    /// JSON with comments and trailing commas.
    Jsonc,
    /// YAML.
    Yaml,
    /// TOML.
    Toml,
    /// INI-style key/value file.
    Ini,
    /// Plain text.
    Text,
    /// Binary content.
    Binary,
}

/// Where the triggered code runs.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ExecutionContext {
    /// Directly on the developer's machine.
    Host,
    /// Inside a container.
    Container,
    /// Inside a tool-provided sandbox.
    Sandbox,
}

/// Objective effect of a matched repository file (ADR-0005 §2–§3).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Effect {
    /// Directly executes code or expands code-execution trust.
    #[default]
    DirectExecution,
    /// Injects natural-language instructions into an AI agent's context.
    AgentInstruction,
}

/// Operating system family.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Platform {
    /// Linux.
    Linux,
    /// macOS.
    Macos,
    /// Windows.
    Windows,
}

/// Behavior of one tool for this mechanism.
#[derive(Clone, Debug, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Tool {
    /// Tool name (for example, `vscode`).
    pub name: String,
    /// How execution starts.
    pub trigger: Trigger,
    /// Protection the tool applies before executing.
    pub gate: Gate,
    /// First tool version with this behavior.
    pub since: Option<String>,
    /// Last tool version with this behavior.
    pub until: Option<String>,
}

/// How execution starts.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Trigger {
    /// Runs without any user action.
    Auto,
    /// Runs automatically once the user has consented (for example, trusted the folder).
    AutoAfterConsent,
    /// Runs on a conventional command the user does not perceive as executing repo code.
    ConventionalCommand,
}

/// Protection applied before execution.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Gate {
    /// No protection.
    None,
    /// Per-execution prompt.
    Prompt,
    /// Workspace trust decision.
    Trust,
    /// Disabled unless the user opts in.
    OptIn,
}

/// Exact declarative matcher (ADR-0005 §3: four primitives, no DSL).
#[derive(Clone, Debug, PartialEq, Eq, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum Matcher {
    /// The path exists.
    // Struct form, not unit: serde ignores `deny_unknown_fields` on unit
    // variants of internally tagged enums, so `selector` would be accepted.
    FilePresence {},
    /// The selected key exists and is non-null and non-empty.
    KeyExists {
        /// Selector as segments; `"[]"` is any array element, `"*"` any map key.
        selector: Vec<String>,
    },
    /// The selected value equals one of the literals.
    KeyEquals {
        /// Selector as segments.
        selector: Vec<String>,
        /// Accepted literal values.
        values: Vec<Literal>,
        /// Compare string literals ASCII case-insensitively (default `false`).
        #[serde(default)]
        ignore_ascii_case: bool,
    },
    /// The selected map has a key named exactly one of `names`.
    KeyNameMatches {
        /// Selector of the map as segments.
        selector: Vec<String>,
        /// Accepted key names.
        names: Vec<String>,
    },
}

/// Literal compared by `key_equals`; floats are intentionally unrepresentable.
#[derive(Clone, Debug, PartialEq, Eq, Deserialize)]
#[serde(untagged)]
pub enum Literal {
    /// Boolean literal.
    Bool(bool),
    /// Integer literal.
    Int(i64),
    /// String literal.
    Str(String),
}

/// Primary evidence for an entry.
#[derive(Clone, Debug, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Evidence {
    /// `https://` URL of the primary source.
    pub url: String,
    /// Kind of source.
    pub kind: EvidenceKind,
    /// Date the URL was last checked (`YYYY-MM-DD`).
    pub checked_at: String,
    /// Optional `https://` archived copy.
    pub archive_url: Option<String>,
}

/// Kind of evidence source.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EvidenceKind {
    /// Official tool documentation.
    OfficialDoc,
    /// Security advisory.
    Advisory,
    /// CVE record.
    Cve,
    /// Upstream source code.
    SourceCode,
    /// Documented real-world incident.
    Incident,
}
