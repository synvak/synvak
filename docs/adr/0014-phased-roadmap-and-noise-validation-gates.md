# ADR-0014: Phased Delivery Roadmap and Noise Validation Gates

- **Status:** Accepted (Amended 2026-12-07)
- **Date:** 2026-12-04

## Context

`synvak`'s core positioning combines a neutral open database (`db/`) with diff-based trust/autorun drift detection (`diff`, `watch`) and semantic ignore/guardrail analysis. Shipping an `audit`-only `v0.1.0` would look indistinguishable from saturated autorun scanners, while cramming all lockfiles and semantic ignore matchers into a single milestone risks stalling releases for months. Every `0.x.0` release must be small, shippable, and empirically calibrated against real repositories to avoid noisy alerts.

## Decision

### 1. Six Balanced Product Phases to `v1.0.0`
- **Phase 1 (`v0.1.0`) — Foundation + `db/` v1 + `audit` & `diff` (autorun):**
  - 3-crate workspace scaffolding, cross-OS CI + determinism matrix + `cargo-deny` + SHA-256 repo fail-closed rejection test + `.gitignore` + `.gitattributes` + `AGENTS.md` + `SECURITY.md`.
  - `db/` v1 (~15–20 highest-impact entries with primary evidence + inert virtual-tree fixtures + build-generated `synvak-db.json`).
  - Unified `diff(base, head)` engine exposing `audit`, `diff` (autorun `db/`, A7 modes, X6 symlinks, X20 `EscapedText`, X22 JSONC/duplicate keys, X25 direct indirection, D2 sensitive filenames), and `explain`, with `text` + `json` outputs.
  - Distribution: GitHub Releases (Linux/macOS/Windows) with `SHA256SUMS` + artifact attestations + `synvak-db.json` + `cargo-binstall`.
- **Phase 2 (`v0.2.0`) — CI-First Adoption (`BaseConfig` + Minimal GitHub Action + `db/` Expansion + A9/C5):**
  - `synvak.toml` (`BaseConfig` read exclusively from `base`, fail-closed on unknown fields + High alert `SVK9xxx` when modified in a PR).
  - `markdown` + `compact` outputs + multi-output `--output`.
  - Minimal fork-safe **GitHub Action** (`markdown` -> `$GITHUB_STEP_SUMMARY`, without SARIF; SARIF 2.1.0 remains in Phase 4).
  - Expand `db/` with high-impact AI coding agent and MCP configs (Cursor, Windsurf, Copilot, Codex, Gemini CLI, etc.) and model **C6** (disabled TLS/signature verification in repository configs) as declarative `db/` entries rather than a bespoke code analyzer.
  - Add **A9** (`.gitattributes` review evasion) and **C5** (semantic `CODEOWNERS`).
  - Publish to `crates.io` (activating `cargo binstall synvak`).
  - **Scope removals (2026-12-07 amendment):** **C1** (net linter/security suppressions) and **C2** (skipped/deleted tests) are removed from the roadmap as noisy, language-specific static-analysis scope creep. Config-level guardrail drift may be revisited post-`v0.2.0` strictly as declarative `db/` data if real users request it.
- **Phase 2.x / Phase 3 (`v0.2.x`–`v0.3.0`) — Local Workflow (`watch` + `pre-commit`) + Semantic Ignores (D1) + Concealment (E1/E2):**
  - `synvak watch` (local post-merge/post-checkout/post-rewrite hook on Tier 1 < 150 ms directly addressing VS Code #342836 trust drift) and `pre-commit` mode (staged index), deferred from `v0.2.0` so CI adoption ships first.
  - Semantic D1 (`.gitignore`, `.dockerignore`, `.npmignore`/`files` with differential tests against `git check-ignore`, `moby/patternmatcher`, and `npm pack --dry-run`).
  - E1 (corrected Unicode: bidi controls, valid TR51 emoji flag tags, Indic/Persian `Script` handling, filenames) and E2 (magic bytes + 8000-byte binary detection + bounded polyglot scan).
  - Add Homebrew tap / winget packaging once CLI stabilizes.
- **Phase 4 (`v0.4.0`) — SARIF 2.1.0 + Core Offline Lockfiles (Batch 1):**
  - Official **SARIF 2.1.0** output (validated against official JSON Schema) integrated into the GitHub Action.
  - Core offline lockfiles (B1–B3, B6 submodules, B8 modifier, A4a manager policy): **npm, pnpm, Cargo, Go**.
- **Phase 5 (`v0.5.0`) — Lockfiles (Batch 2) + Combinations + Agent Hooks:**
  - Remaining lockfiles: **Yarn (Classic/Berry), Bun (`bun.lock`), Python (`uv.lock`, `poetry.lock`)**.
  - Deterministic cross-signal **combination rules** (`6xxx`) + enhancers (E3 bounded decoding, H1 external endpoints), official **AI agent pre-push hook recipes**, and optional weekly Kani verification on the 3 small pure security kernels.
- **Phase 6 (`v1.0.0`) — Stabilization & 15-Year Contract:**
  - Freeze CLI surface, exit codes, `report_schema_version = "1.0"`, `db/schema/v1`, and `SVK1001..` after real-world validation, preceded by mandatory **`v1.0.0-rc.1`**.
- **Post-1.0 (strictly demand-driven, anti-overengineering):** Coarse `capabilities.lock`, optional `tree-sitter` (`ast` Cargo feature for C3), native GitLab/Forgejo formats, sibling `synvak-mcp` crate, optional cached network checks only if adding value beyond OSV-Scanner.

### 2. Mandatory Noise & Recall Calibration Gates (Before Every `0.x.0` Tag)
Instead of a throwaway prototype in another language, run the actual alpha Rust binary before tagging each `0.x.0` milestone against a reproducible, diverse real-world corpus (JS/TS monorepo, Rust, Go, Python, multilingual RTL/CJK/emoji docs, repos with legitimate Dockerfiles/binary fixtures):
- **100% recall** on the incident/positive fixture corpus (zero silent misses).
- **≤ 2% false-positive rate** for `high`/`critical` signals across benign real PRs (~20 repos / ~50 PRs for `v0.1.0`; ~100 PRs across ~20 repos for `v0.2.0`+). Any signal exceeding the threshold must be recalibrated, downgraded to a combination enhancer, or cut prior to tagging.

## Alternatives Considered

- **Throwaway Python prototype before `v0.1.0`:** Rejected as duplicated effort; running the real Rust alpha binary validates both signal noise and performance budgets (< 200 ms / < 10 s) simultaneously.
- **Shipping `audit`-only in `v0.1.0` and deferring `watch` to `v0.4.0`:** Rejected because `audit`-only competes in a crowded niche while `diff` and `watch` reuse the exact same Tier-1 engine.

## Consequences

- **Positive:** `synvak` differentiates from day one (`db/` + `audit` + `diff`), delivers daily developer value by `v0.2.0` (`watch`), avoids overloaded milestones, and proves low noise empirically before every release.
- **Negative:** Requires maintaining a small reproducible real-world validation benchmark script locally before each `0.x.0` tag.
