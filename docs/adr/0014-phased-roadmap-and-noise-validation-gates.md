# ADR-0014: Phased Delivery Roadmap and Noise Validation Gates

- **Status:** Accepted (Amended 2026-12-07, 2026-12-22)
- **Date:** 2026-12-04

## Context

`synvak`'s core positioning combines a neutral open database (`db/`) with diff-based trust/autorun drift detection (`diff`) and semantic ignore/guardrail analysis. Shipping an `audit`-only `v0.1.0` would look indistinguishable from saturated autorun scanners, while cramming all lockfiles and semantic ignore matchers into a single milestone risks stalling releases for months. Every `0.x.0` release must be small, shippable, and empirically calibrated against real repositories to avoid noisy alerts.

## Decision

### 1. One Headline per Version (2026-12-22 amendment)
The exact steps, their order, and what "done" means for each one live in [`docs/roadmap.md`](../roadmap.md). This record keeps the decisions behind that order.

| Version | Headline | Main contents |
|---|---|---|
| `v0.1.x` (shipped) | Foundation | `audit`, `diff`, `explain`, an 18-entry `db/`, signed releases, crates.io |
| `v0.2.0` | See the files real attacks use | Base-only `synvak.toml`, A9, faster matching, Gemini CLI and Cursor launchers; then stricter limits and the remaining launchers in `v0.2.1` |
| `v0.3.0` | Inside your pull request | `text` that shows the command, `markdown` and `compact`, GitHub Action (ADR-0017); then more tools and C6 (TOML only, conditional) in `v0.3.x` batches |
| `v0.4.0` | A lockfile for what a repository may run | `capabilities.lock`, C5 (ADR-0016), SARIF 2.1.0 |
| `v0.5.0` | Hidden content | Unicode concealment (E1), content that does not match its type (E2) |
| `v0.6.0` | Fewer blind spots | Ignore files (D1), lockfile source changes, combination rules |
| `v1.0.0` | The long-term contract | Freeze of the CLI, exit codes, JSON, `db/schema/v1`, and signal IDs after `v1.0.0-rc.1` |

**Ordering rules:**
1. Files used in real campaigns come before new kinds of analysis. During an active campaign they come before everything else.
2. A lookup comes before more database entries, because without it each entry adds cost to every path.
3. If a Git command plus `diff` already does the job, it is documented, not built.
4. Each version has one headline. Work that does not serve it moves to a later version.

**What moved, and why:**

| Item | From | To | Reason |
|---|---|---|---|
| Launchers of the 2026 campaigns | One item among many in `v0.2.0` | The main content of `v0.2.0` | Four campaigns between June and December 2026 used `.gemini/settings.json`, and `db/` did not have it on 2026-12-22 |
| `markdown`, `compact`, GitHub Action | `v0.2.0` | `v0.3.0` | Together with the campaign files they made one release of about 30 pull requests. Smaller ones reach users sooner |
| C5 (`CODEOWNERS`) | `v0.2.0` | `v0.4.0` | It needs a weakened file to be merged first, while the campaigns run code when the folder is opened |
| `capabilities.lock` | Post-1.0 | `v0.4.0` | It lets a team accept what exists today and fail only on what is new |
| E1, E2, and D1 | `v0.3.0` | `v0.5.0` and `v0.6.0` | Launchers come first. [GlassWorm](https://www.aikido.dev/blog/glassworm-returns-unicode-attack-github-npm-vscode) did hide code in invisible characters in March 2026, but finding it means reading every changed file, which is a new cost |
| `watch` and `pre-commit` mode | `v0.2.x`–`v0.3.0` | Documented recipes | `diff` already accepts the upstream commit and the tree from `git write-tree` |
| Full lockfile analysis for seven formats | `v0.4.0`–`v0.5.0` | Only source changes, npm and pnpm first, in `v0.6.0` | Dependency scanners already cover the rest |
| Kani, E3, H1, `synvak-mcp`, native GitLab and Forgejo formats | `v0.5.0` or later | Only if users ask | Cost without a known user |

C1 (net linter suppressions) and C2 (skipped or deleted tests) stay out of the roadmap, as decided on 2026-12-07: they are noisy, language-specific static analysis.

### 2. Mandatory Noise & Recall Calibration Gates (Before Every `0.x.0` Tag)
Instead of a throwaway prototype in another language, run the actual alpha Rust binary before tagging each `0.x.0` milestone against a reproducible, diverse real-world corpus (JS/TS monorepo, Rust, Go, Python, multilingual RTL/CJK/emoji docs, repos with legitimate Dockerfiles/binary fixtures):
- **100% recall** on the incident/positive fixture corpus (zero silent misses).
- **≤ 2% false-positive rate** for `high`/`critical` signals across benign real PRs (~20 repos / ~50 PRs for `v0.1.0`; ~100 PRs across ~20 repos for `v0.2.0`+). Any signal exceeding the threshold must be recalibrated, downgraded to a combination enhancer, or cut prior to tagging.
- **(2026-12-22 amendment)** The corpus includes branches that are behind `main`, the budgets of ADR-0008 §1 are measured on it, and every published campaign that writes files into repositories is part of the incident corpus (ADR-0018 §2).

## Alternatives Considered

- **Throwaway Python prototype before `v0.1.0`:** Rejected as duplicated effort; running the real Rust alpha binary validates both signal noise and performance budgets (< 200 ms / < 10 s) simultaneously.
- **Shipping `audit`-only in `v0.1.0`:** Rejected because `audit`-only competes in a crowded niche while `diff` reuses the same engine.
- **C5 before the campaign files (2026-12-22):** Rejected because it would delay the release that detects attacks already seen, for a check whose damage needs a second pull request.

## Consequences

- **Positive:** `synvak` differentiates from day one (`db/` + `audit` + `diff`), detects the files of real campaigns by `v0.2.0` and works in every pull request by `v0.3.0`, avoids overloaded milestones, and proves low noise empirically before every release.
- **Negative:** Requires maintaining a small reproducible real-world validation benchmark script locally before each `0.x.0` tag.
