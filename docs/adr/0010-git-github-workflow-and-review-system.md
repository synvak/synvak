# ADR-0010: Git/GitHub Workflow, Stacked PRs, Labels, and Agent-Assisted Review

- **Status:** Accepted (Amended 2026-12-22)
- **Date:** 2026-12-04

## Context

`synvak` will be developed incrementally with AI coding agents and external contributors, requiring small reviewable changes (≤ ~500 lines), strong protection of `main` and policy files, zero AI attribution in git history, and a lightweight review workflow that scales without overengineering or unsafe fork permissions.

## Decision

### 1. Branching, PR Size, and Stacked PRs
- **Trunk-based development:** Only `main` is permanent (always green and releasable); no `develop` or GitFlow branches.
- **Branch naming:** `<type>/<issue-or-slug>` (e.g., `feat/42-jsonc-parser`, `db/vscode-tasks`, `fix/18-symlink-loop`, `chore/ci-determinism`).
- **PR size cap (≤ ~500 lines):** Measured excluding `Cargo.lock` and pure fixtures/golden files.
- **Stacked PRs policy:** Prefer independent PRs directly against `main` whenever possible (GitHub's native squash-merge requires manual rebasing on stacked children). When strict ordering is unavoidable, cap stacks at **≤ 3 PRs** (`#1 -> main`, `#2 -> branch-1`, `#3 -> branch-2`) with an explicit stack table in the PR description and label `stacked-pr`.

### 2. Merge Strategy & Commit Hygiene
- **Squash and merge only** into `main` (1 PR = 1 atomic, revertible commit).
- **Conventional Commits** enforced on PR titles via CI (`feat`, `fix`, `db`, `docs`, `ci`, `chore`, `refactor`, `test`).
- **No AI attribution:** CI check rejects `Co-Authored-By` trailers or AI tool attribution in commit messages and PR metadata.

### 3. `main` Protection (GitHub Rulesets) & `CODEOWNERS`
- Block direct pushes, force-pushes, and branch deletion on `main`.
- **Required Status Checks:** `fmt`, `clippy` (with `disallowed-types`/`methods`), `test` (Linux/macOS/Windows), `determinism-cross-os`, `db-validate`, `file-size-limit (≤ 350)`, `cargo-deny`, `no-private-files`, `conventional-title`, and `no-ai-attribution`. `publish-dry-run` and `synvak-dogfood` already run on every PR and become required in roadmap step 0.3-A1.
- **`CODEOWNERS`** has to cover `clippy.toml`, `deny.toml`, `rust-toolchain.toml`, `.github/**`, `scripts/**`, `docs/adr/**`, `crates/synvak-db/db/**`, `crates/synvak-db/build.rs`, `crates/*/tests/**`, every `Cargo.toml`, `Cargo.lock`, `AGENTS.md`, `SECURITY.md`, `.gitignore`, and `.gitattributes` (2026-12-22 amendment: the old list named folders that do not exist; the file itself is corrected in roadmap step 0.3-A1). *Require review from Code Owners* is enabled in the Ruleset only once the project has ≥ 2 maintainers (GitHub forbids self-approval, so a solo maintainer would be blocked or forced to bypass). Until then, the `review:*` labels and the PR checklist are mandatory and the maintainer explicitly self-reviews every flagged PR.

### 4. Label Taxonomy (Compact, ~15 Labels)
- **Type:** `type:bug`, `type:feat`, `type:db-entry`, `type:false-positive`, `type:security`, `type:docs`.
- **State:** `status:needs-triage`, `status:blocked`, `good-first-issue`.
- **Review:** `size:over-500`, `review:policy-change`, `review:test-change`, `review:db-change`, `stacked-pr`. **(2026-12-22 amendment):** the maintainer sets them by hand, because a workflow would need a write token that pull requests from forks do not get.

### 5. Issue & PR Templates
- **YAML Issue Forms:** `bug.yml`, `new-db-entry.yml` (requires official evidence URL + tool + trigger + fixture), `false-positive.yml`, `incident-corpus.yml`, `feature.yml` (includes the 15-year scope filter: *"What trust/execution does this grant or guardrail does it remove?"*).
- **PR template:** Short checklist covering ≤ 500 lines / stack link, determinism & tests, no AI attribution, no private working files, and ADR/doc updates.

### 6. Two-Tier Agent-Assisted Review System
- **Tier 1 (deterministic, every PR via GitHub Actions, safe on forks):** Diff size and sensitive paths in the job summary (roadmap step 0.3-A2), `db/` schema/fixture validation, file line-count enforcement, AI attribution check, private-file leak check.
- **Tier 2 (on-demand AI review, never auto-merge, never runs with secrets on fork PRs):** Fixed review checklist focused on determinism, fail-closed edge cases, test-cheating detection, and overengineering. A human maintainer always approves and merges.

## Alternatives Considered

- **GitFlow (`develop` + release branches):** Rejected as unnecessary ceremony for a single-binary CLI.
- **Merge commits / Rebase-and-merge:** Rejected in favor of squash-and-merge to keep `main` linear, bisectable, and strictly one commit per reviewed PR.
- **Automated LLM PR reviewer running on all fork PRs:** Rejected due to secret-exposure risks on untrusted forks and noisy/non-deterministic feedback.

## Consequences

- **Positive:** Clean linear git history; fast, focused reviews; automatic visibility whenever policies, tests, or `db/` are touched; safe handling of untrusted fork PRs.
- **Negative:** Stacked PRs require manual rebasing after base PRs squash-merge (mitigated by keeping stacks ≤ 3 and preferring independent slices).
