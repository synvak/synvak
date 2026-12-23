# ADR-0013: AI Agent Collaboration Rules (`AGENTS.md`) and Private Memory Split

- **Status:** Accepted (Amended 2026-12-22)
- **Date:** 2026-12-04

## Context

`synvak` will be built and maintained with AI coding agents alongside human contributors. Bloated agent instruction files waste context tokens and get ignored, while relying on agent "goodwill" fails whenever an agent tries to shortcut failing tests, add unvetted crates, or perform drive-by refactors that break PR size limits.

## Decision

### 1. Concise Public `AGENTS.md` (Root, English, ≤ 120 Lines)
Maintain a single, operational `AGENTS.md` at repository root that links to `docs/adr/` for rationale and lists only enforceable rules and exact commands:
- **Architecture map:** 3-crate workspace (`synvak-db`, `synvak-core`, `synvak-cli`) + `db/` and compiler-enforced dependency direction.
- **Non-negotiable invariants:**
  1. 100% bit-for-bit determinism (`BTreeMap`/`BTreeSet` only, no `SystemTime`/`Instant`, no `f32`/`f64`, `#![forbid(unsafe_code)]`, cross-platform Linux/macOS/Windows).
  2. Use shield types in `synvak-core` (`RepoPath`, `BaseConfig`, `EscapedText`, structured `synvak` error enums — never absolute host `PathBuf`, lossy `String` map keys, or raw `err.to_string()` in findings).
  3. File size limits (250 lines target / 350 lines hard max for `crates/**/src/**/*.rs`) and PR size cap (≤ ~500 lines; no drive-by refactors of unrelated files).
  4. Zero new dependencies in `Cargo.toml` without explicit maintainer approval and green `cargo deny check`.
  5. Inert virtual-tree fixtures only (`fixture.toml` with harmless payloads); never execute analyzed code or commit active autorun configs in `tests/` or `db/fixtures/`.
  6. Never invent tool behaviors, format specs, or evidence URLs — verify against primary sources/tests or explicitly state uncertainty.
  7. Never weaken tests, golden files, `clippy.toml`, `deny.toml`, or CI workflows to make checks pass.
  8. No destructive git commands or hook bypasses (`--no-verify`, `push --force`, `reset --hard`, creating/moving `v*` tags); verify `git rev-parse --show-toplevel` before git operations; Conventional Commits with **zero AI attribution**; never commit local agent configs, prompts, scratch notes, or secrets.
- **Exact pre-PR verification commands:** `cargo fmt --check`, `cargo clippy --all-targets -- -D warnings`, `cargo test`, `cargo deny check`, and file-size check.

### 2. Automated Anti-Cheating Gates (Never Trust Agent Goodwill)
- **Compile-time / Clippy:** `#![forbid(unsafe_code)]`, `disallowed-types`/`methods` (`HashMap`, `HashSet`, `SystemTime`, `Instant`), `clippy::unwrap_used`, `deny_unknown_fields`.
- **Remote CI (non-bypassable boundary):** Enforces ≤ 350 lines/file, rejects new `#[ignore]` without linked issue, catches test-count drops, enforces `no-ai-attribution` and `no-private-files`, reports changes to tests and policy files, which need an explicit maintainer review (`CODEOWNERS` approval required once there are ≥ 2 maintainers, ADR-0010), and dogfoods `synvak diff`. **(2026-12-22 amendment):** that report, the `#[ignore]` check, and the test-count check are not built yet (roadmap step 0.3-A2). Until then the reviewer checks them by hand.
- **4-question human/reviewer merge checklist:** (1) 100% deterministic & fail-closed? (2) Any unnecessary overengineering for this phase? (3) Were any tests, lints, or policies weakened? (4) Does it pass the 15-year scope filter (*"What does this grant or remove?"*)?

### 3. Clean Separation: Public `AGENTS.md` vs Personal Local Agent Setup
- **`AGENTS.md` (public):** Universal technical rules for any contributor or agent; does **not** reference personal maintainer tooling, local memory systems, or private directories.
- **Local maintainer/contributor memory (gitignored):** Personal interaction preferences and local session memory live strictly outside version control (excluded via `.gitignore`) so public instructions stay lean and universal.

## Alternatives Considered

- **Long, comprehensive `AGENTS.md` (500+ lines):** Rejected because verbose rules degrade agent compliance and waste context tokens.
- **Putting personal local workflows inside public `AGENTS.md`:** Rejected because external contributors do not share the same local tooling or preferences.

## Consequences

- **Positive:** Short, high-signal instructions that agents actually follow; critical invariants backed by the Rust compiler and remote CI rather than prose alone; zero leakage of personal workflows into the public repo.
- **Negative:** Maintainers using local memory tools must keep their personal summaries synced separately from `docs/adr/`.
