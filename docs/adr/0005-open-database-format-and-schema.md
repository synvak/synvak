# ADR-0005: Open Database Format, Schema, and Verification Rules (`db/`)

- **Status:** Accepted (Amended 2026-12-08, 2026-12-22, 2026-12-31)
- **Date:** 2026-12-03

> **Location (2026-12-08 amendment):** `db/` now lives at `crates/synvak-db/db/` so the `synvak-db` crate published on crates.io embeds the same single source of truth (ADR-0004). Every `db/...` path in this record is relative to that directory; the format, schema, rules, and CC0-1.0 dedication are unchanged.

## Context

`synvak`'s primary long-term community asset is a neutral, versioned open database (`db/`, CC0-1.0) of repository files that execute code or expand trust without an explicit user command. To serve both `synvak` and external consumers (competing scanners, editors, AI agents) across Linux, macOS, and Windows over 5–15 years, the database must be strictly deterministic, unambiguous, safe to host inside our own repository, and impossible to populate without primary evidence.

## Decision

1. **Authoring format and compiled artifact:**
   - **Source of truth:** One TOML file per trigger mechanism in `db/entries/<category>/<id>.toml`, validated in CI by the `synvak-db` schema types with strict `deny_unknown_fields` (the Rust types are the v1 schema). A published `db/schema/v1/entry.schema.json` for external consumers is deferred until there is demand, to avoid a second hand-maintained schema drifting from the types.
   - **Compiled artifact:** Every build deterministically generates `synvak-db.json` from `db/entries/` (build artifact: never committed, gitignored, attached to each GitHub Release; canonical compact JSON per RFC 8785 / JCS: UTF-8, LF trailing newline, no `float` types allowed, object keys sorted by ASCII byte order, entries sorted by `id`, non-precedence sets like `platforms` sorted ASCII, precedence arrays like `paths` and `tools` preserved in declared order, zero build timestamps).
   - **Snapshot hash:** The embedded DB SHA-256 reported in every `synvak` output is computed **exclusively** over the canonical `synvak-db.json` bytes (never raw `.toml` files on disk, preventing Windows CRLF drift). `.gitattributes` sets `db/** text=auto eol=lf` and `db/fixtures/** -text`.
   - **Consumer compatibility:** `schema_version` (`1.0`, `1.1`...) allows additive optional fields in `synvak-db.json` without breaking v1 readers. **(2026-12-31 amendment):** `schema_version` is `"1.1"` with the additive `effect` field on every entry (`direct_execution` default, `agent_instruction` for agent-prompt/rule files).
   - **Integrity:** Release `synvak-db.json` artifacts are covered by `SHA256SUMS` and GitHub Artifact Attestations (ADR-0007). Runtime uses only the binary-embedded DB. Loading an external DB (e.g., a future `--db <path>` flag) is out of scope until a dedicated ADR defines its verification.

2. **Strict inclusion rule and neutrality:**
   - An entry is included **only** if it executes code or expands trust without an explicit user command (opening a folder, cloning, `cd`, package install, starting an agent session), **or** **(2026-12-31 amendment)** if it is a repository instruction file automatically injected into an AI coding agent's context (`effect = "agent_instruction"`) that real campaigns use to steer the agent into running commands.
   - `db/` records **objective, verifiable facts only** — never `synvak`-specific `severity` opinions. `synvak-core` derives severity from those facts and context (`audit` vs `diff`, combinations); `effect = "agent_instruction"` ranks below direct launchers (`low`) because the file executes nothing on its own.

3. **Schema structure and unambiguous matching:**
   - **Immutable IDs:** `^[a-z0-9]+(\.[a-z0-9-]+){2}$` (`<category>.<tool_or_ecosystem>.<mechanism>`). IDs are never deleted or reused. Lifecycle `status`: `active | historical | deprecated` (`until` required for `historical`, `superseded_by` required for `deprecated`).
   - **Per-tool behavior:** `trigger` (`auto | auto_after_consent | conventional_command`), `gate` (`none | prompt | trust | opt_in`), `since`, and `until` live inside `[[tools]]` so a single file with different tool protections (e.g., VS Code `trust` vs Cursor `none` on `.vscode/tasks.json`) is modeled accurately. Top-level carries `execution_context` (`host | container | sandbox`), `effect` (`direct_execution` default | `agent_instruction`), `platforms`, and `format` (`json | jsonc | yaml | toml | ini | text | binary`).
   - **Closed glob grammar for `paths`:** Ordered list (reflecting precedence such as `GNUmakefile` before `Makefile`); no separate `scope` field. Only literals, `*` (any char except `/`, including leading `.`), and `**/` (zero or more segments). Braces `{a,b}`, `[...]`, `?`, `!`, and `\` are forbidden. Default `case_sensitive = false` uses strict ASCII case-folding (immune to locale and Unicode version drift); matches occurring only via case-folding are flagged (`matched_via_case_folding`).
   - **Exact declarative matching (no Turing-complete DSL):** Selector paths use **arrays of segments** (e.g., `["python.defaultInterpreterPath"]`, `["tasks", "[]", "runOptions", "runOn"]`, `["hooks", "*", "[]", "hooks", "[]", "command"]`) to prevent ambiguity with literal dots in keys. Only 4 primitives: `file_presence`, `key_exists` (non-null, non-empty, polymorphic string/array/object), `key_equals` (exact literal list), and `key_name_matches` (exact map key list). Optional `script_ref_fields` marks fields scanned for local script indirection (X25).
   - **Optional `builtin`:** Never replaces declarative metadata; entries using `builtin` must still populate `paths`, `format`, best-effort `match`, and `detection_notes` so external consumers receive actionable data.

4. **Mandatory evidence, inert fixtures, and DB self-security:**
   - **Evidence:** Minimum one primary `evidence` entry (`url` strictly `https://`, `kind`: `official_doc | advisory | cve | source_code | incident`, `checked_at`, optional `archive_url`). No network calls in PR CI. **(2026-12-22 amendment):** the questions each entry must answer (location, value shapes, scope, gate, scripts), and when it is checked again, are in ADR-0018 §1 and §6.
   - **Inert virtual-tree fixtures:** Every entry requires at least one positive and one negative fixture in `db/fixtures/<id>/fixture.toml` using `[[files]]` (`path`, `mode`, `content` / `content_file` / `content_base64`, `symlink_target`, plus `base`/`head` for diff fixtures) with harmless payloads (`echo synvak-fixture`). This supports multi-file indirection/symlink/shadowing tests, works identically on Linux/macOS/Windows, and guarantees opening the `synvak` repo never triggers autorun.
   - **Self-security:** CI dogfoods control/bidi character checks (E1) on `db/` strings, enforces `https://` URLs, and protects `db/` via `CODEOWNERS`.

## Alternatives Considered

- **YAML or raw JSON authoring:** YAML introduces parser traps (billion laughs, implicit booleans, archived `serde_yaml`); raw JSON lacks comments and clean PR diffs.
- **Dot-delimited selector strings (`a.b`):** Breaks keys containing literal dots (e.g., `.vscode/settings.json`).
- **Real repository files as fixtures:** Unsafe when opening `synvak` in IDEs/agents and broken on Windows/macOS for symlinks, NTFS names, and case collisions.

## Consequences

- **Positive:** Byte-identical DB snapshots across Linux, macOS, and Windows; safe, multi-file, cross-platform fixtures; zero-ambiguity schema consumable by competing tools and agents; tamper-evident attested releases.
- **Negative:** Slightly stricter authoring rules for contributors (mitigated by clear templates and CI error messages); test harness must build virtual/ephemeral git trees from `fixture.toml`.
