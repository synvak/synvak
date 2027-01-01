# ADR-0009: Output Formats, Exit Codes, and Permanent Signal IDs

- **Status:** Accepted (Amended 2026-12-07, 2026-12-22, 2027-01-01)
- **Date:** 2026-12-04

## Context

`synvak`'s reports are consumed by humans in terminals, CI code-scanning UIs across multiple forges, pre-commit hooks, and AI agents. Signal IDs must remain valid for 15+ years (ShellCheck model), outputs must never become an injection vector (terminal OSC/CSI, GitHub workflow commands, Markdown/HTML, SARIF rejections), and exit codes must be unambiguous for automation.

## Decision

### 1. Permanent Signal IDs (`SVK1001`–`SVK9999`)
- **Format:** 4-digit opaque permanent ID (`SVK1001`–`SVK9999`), intentionally decoupled from mutable family letters. Thousand-blocks are allocation ranges only (`1xxx` autorun, `2xxx` trust, `3xxx` guardrails, `4xxx` ignores, `5xxx` concealment, `6xxx` combinations, `9xxx` engine/policy/fail-closed).
- **Dual identity:** Each finding reports both `signal_id` (`SVK1001`, immutable rule class) and optional `db_entry_id` (`ide.vscode.tasks-folder-open`, specific `db/` trigger).
- **Lifecycle rules (enforced via append-only CI test):**
  - IDs are never deleted or reused; retired IDs keep `status = "retired"` in `synvak explain` and emit an `info` warning if referenced in legacy `synvak.toml` suppressions.
  - Rule splits allocate new IDs without mutating the meaning of the original ID.

### 2. Output Formats & Multi-Output
- **Supported formats:**
  - `text` (default, v0.1): 5-second capability summary at top, warnings, sorted findings, then the mandatory scope header last (`mode`, `base_oid`, `head_oid`, `files_scanned`, `files_skipped`, `db_sha256`, `config_source`; unchanged fields). Each finding with a database entry shows the entry title, `excerpt:` (a bounded command excerpt, escaped and cut at 120 escaped characters, with trusted `... (cut)` and singular/plural `+N more command(s)` markers), `when:` (tool names and trigger/gate wording from the entry), and `id:` before any hashes. When at least one excerpt is printed, one trusted line follows `findings:`: `excerpts can be incomplete; open the file before you trust it`. A `command` and its sibling `args` form one excerpt; an array-of-strings value is one JSON-like list item. **(2027-01-01 amendment):** the scope header moved after findings, and findings without an entry show their message and `:line:column` location followed by `id:`; `agent_instruction` entries never claim that something runs; conventional commands read `when you run it`. List elements are JSON-escaped, plain strings starting with `[` or `"` after blanks are JSON strings, newlines and tabs stay escapes, and only runs of three or more blank characters collapse (marked cut, including U+1680 and U+205F). Values that are not strings or arrays of strings are simply not excerpts; there is no completeness or not-shown state. `env` values are never excerpts, joining and blank collapsing are charged by bytes, and command excerpts are not written to JSON `untrusted_snippet`, keeping JSON bytes unchanged for these findings. Respects `NO_COLOR` and `--color=never|auto|always`. In `diff`, when the selected commands changed, the shown excerpt is the first newly added command within the work budget.
  - `json` (v0.1): versioned canonical JSON (`report_schema_version = "1.0"`, RFC 8785 / sorted keys, no floats, no BOM, trailing LF), structurally separating trusted metadata from untrusted repo fields (`untrusted_path`, `untrusted_snippet` ≤ 120 escaped chars) and including a structured `warnings[]` array.
  - `markdown` (v0.3, moved from v0.2 on 2026-12-22): forge-agnostic GFM (GitHub `$GITHUB_STEP_SUMMARY`, GitLab MR, Forgejo/Gitea PRs), bounded < 1 MiB.
  - `compact` (v0.3, moved from v0.2 on 2026-12-22): single-line `path:line:col: SVK1001 ...` for editors/problem matchers.
  - `sarif` (v0.4): SARIF 2.1.0 (`message.text` only, never markdown), validated against the official SARIF 2.1.0 JSON Schema in CI; RFC 3986 percent-encoded `artifactLocation.uri` from raw `RepoPath`; deterministic `partialFingerprints`; deterministic truncation before 5,000 results and < 10 MB gzip emitting a synthetic `high` `SVK9001` truncation finding.
- **Multi-output in a single run:** Repeatable `--output <format>:<path>` flag (e.g., `--output sarif:report.sarif --output markdown:summary.md`) renders multiple formats from the same in-memory `Report` without re-running analysis. **(2026-12-22 amendment):** built only if users ask. Until then, one run writes one format, and two runs on the same commits agree byte for byte (ADR-0006).
- **Deferred / Rejected:** GitLab Code Quality JSON deferred to post-1.0, demand-driven (ADR-0014); HTML, PDF, CSV, and JUnit XML rejected (XSS risk / overengineering — transform `json` externally if needed).

### 3. Output Security & Stream Discipline
- **`EscapedText` escaping:** Escape all `C0` (`0x00–0x1F`, blocking `\r`/`\b` line erasure and `ESC`), `DEL` (`0x7F`), all `C1` (`U+0080–U+009F`, blocking 8-bit CSI/OSC 52 clipboard hijacking), `U+2028`/`U+2029`, and all `Bidi_Control`/`Default_Ignorable_Code_Point` to `\xHH`/`\u{XXXX}`. Neutralize GitHub Actions workflow commands (`::`, `%0A`, `%0D`, `%25`).
- **Markdown escaping:** Escape HTML (`<>&"'`), Markdown syntax, defang URLs (`hxxps://`), and neutralize `@` mentions in untrusted strings.
- **Strict `stdout` / `stderr` separation:** `stdout` emits only the requested format document (never polluted by warnings/progress); CLI diagnostics go to `stderr`, and critical warnings also live inside `warnings[]` in JSON/SARIF. `warnings[]` only contains warnings derived from inputs of the determinism contract (ADR-0006); host-environment diagnostics go to `stderr` only.

### 4. Exit Codes & Fail-Closed Severity
- `0`: Run succeeded without findings meeting/exceeding `--fail-on` (default `--fail-on none`: inform-only for frictionless adoption).
- `1`: One or more findings meet/exceed `--fail-on <info|low|medium|high|critical>`.
  - `UNANALYZED` on **Tier 1** paths (exec-configs, `synvak.toml`, ignore files, lockfiles) has a floor of **`high`** severity so attackers cannot evade `--fail-on high` by corrupting or inflating configs, and **must never downgrade a `critical` entry**: if an unanalyzed Tier 1 path matches a `critical` (`auto` + `none` gate, not `effect = "agent_instruction"`, which ranks `low`) `db/` entry, its fail-closed severity must be **`critical`** so attackers cannot evade `--fail-on critical` either (mandatory precondition before adding the first `auto` + `none` `db/` entry). Tier 2 `UNANALYZED` defaults to `low`.
  - **Unchanged syntax errors (2027-01-01 amendment):** in `diff`, a `high` syntax error in a **strict JSON** config (`format = "json"`) is reported at **`medium`** when the config resolves to the same blob and mode in both trees. A strict JSON tool rejects such a file, so nothing in it runs. Without this, one test file that is broken on purpose made every pull request of a repository fail `--fail-on high` ([held-out calibration](../calibration/heldout-report.md)). The finding is never removed, and everything else keeps its floor: a config that changed, JSONC (editors tolerate errors), a parser limit, a leading BOM (npm accepts it), invalid UTF-8, an invalid string escape or control character (`JSON.parse` accepts a lone surrogate such as `"\ud83d"`), and `critical`. **Accepted risk:** if the database marks a tool as strict and it is not, a change to a script that only this config names is reported as `medium`. Bun is a known case: it accepts comments and trailing commas in `package.json`, which npm rejects. A valid `package.json` whose script changed is also `medium`, so its severity is not lower than usual.
- `2`: CLI usage, configuration (`synvak.toml`), or git range error (e.g., unknown config key, shallow clone missing parent, unsupported SHA-256 repository).
- `3`: Fatal environment / I/O error.
- Precedence: fatal errors (`2`, `3`) always override `0`/`1`.

## Alternatives Considered

- **`SVK-<FAMILY><NN>` (e.g., `SVK-A01`):** Rejected because signals occasionally move categories (already observed in Phase 0 with `A9 -> E` and `F1 -> C6`) and 2 digits cap families at 99 entries.
- **Naming the Markdown format `github-summary`:** Rejected because the exact same safe GFM renderer serves GitLab, Forgejo, and Gitea.
- **Separate `--fail-on-unanalyzed` opt-in flag:** Rejected because forgetting the flag would allow trivial bypass of `--fail-on high` via malformed configs.

## Consequences

- **Positive:** True 15-year ID stability; defense-in-depth against terminal, Actions, SARIF, and Markdown injection; single-pass multi-output for CI; clean automation semantics for agents and hooks.
- **Negative:** Slightly more code in SARIF URI encoding and escaping tests (offset by zero runtime cost and shared `EscapedText` type).
