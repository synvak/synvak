# Roadmap

What `synvak` does next, step by step and in order. There are no dates: a version ships when its exit gates pass.

- The reasons behind this order are in [ADR-0014](adr/0014-phased-roadmap-and-noise-validation-gates.md). This file only lists the steps.
- One step is one pull request of at most ~500 lines, unless it says otherwise.
- Every step also meets [AGENTS.md](../AGENTS.md) and the [detection quality bar](adr/0018-detection-quality-bar.md).
- **Decision** means a maintainer answers before any code is written. **Maintainer** means a person has to do it.

## Where Things Stand

- **`v0.2.1`:** fixes for CLI repository discovery and revision syntax, `.gitattributes`, JSON launcher messages, and X25 severity, plus 26 database entries (adding `binding.gyp`, `.cursor/worktrees.json`, and Cursor as a second tool for Claude Code hooks). It is published (step 0.2-D8 done) and was the latest release on [GitHub Releases](https://github.com/synvak/synvak/releases).
- **`v0.2.2`:** Cursor project rules (`agent.cursor.rules`, `low`), text findings that say who runs each command and when with bounded excerpts, lower noise in `diff` for unchanged strict JSON syntax errors, the remaining Claude Code launcher keys, and npm packaging of the released binaries. Prepared; the maintainer signs and pushes the `v0.2.2` tag to publish.

Promised in an ADR and not built yet:

| Promise | ADR | Step |
|---|---|---|
| `CODEOWNERS` paths and the two missing required checks | [0010](adr/0010-git-github-workflow-and-review-system.md) §3 | 0.3-A1 |
| Issue forms, PR size and policy report, checks for `#[ignore]` and dropped tests | [0010](adr/0010-git-github-workflow-and-review-system.md) §5–6, [0013](adr/0013-agent-collaboration-and-guardrails.md) §2 | 0.3-A2 |
| Weekly fuzzing and synthetic benchmark | [0006](adr/0006-determinism-contract-and-testing-strategy.md) §3.4, [0008](adr/0008-performance-budgets-and-benchmarks.md) §3 | 0.3-A3 |

## v0.2.0 — See the Files Real Attacks Use

A small release: what was already on `main`, faster, with the launchers that current campaigns use.

Five campaigns of 2026 committed editor and AI-agent files into repositories: [Miasma](https://www.stepsecurity.io/blog/miasma-worm-hits-microsoft-again-azure-functions-action-and-72-other-repositories-disabled-after-supply-chain-attack-targeting-ai-coding-agents) and [Hades](https://www.pillar.security/blog/your-agents-answer-to-hades-how-one-commit-hijacks-4-ai-coding-tools) in June, [ChainDrop](https://www.pillar.security/blog/chaindrop-when-opening-a-repository-becomes-execution) in August, [testmetest](https://research.jfrog.com/post/beyond-testmetest-42-hijacked-github-repos/) in October, and [AI Hulud](https://www.air.security/blog-posts/ai-hulud) in December. `synvak` already reports their Claude Code, VS Code, Gemini and Cursor MCP files and the script they point to, and, since 0.2-D6, the Cursor rules file. That file runs nothing by itself, it only gives orders to an agent, so it is reported as `low`.

| Step | Change | Done when |
|---|---|---|
| 0.2-A1 (done) | Look up database globs by their last path segment instead of trying every glob on every path, so new entries cost almost nothing. Add a script that builds the synthetic 10k- and 100k-file repositories of ADR-0008 | A property test shows that the lookup and the full scan return the same entries in the same order, also with several databases; golden files do not change; `diff` on the 100k-file repository is at least twice as fast |
| 0.2-B1 (done) | Add the layouts of the five campaigns to `docs/calibration/incidents.toml`, inert, with the launchers that are already detected | `python3 scripts/noise-gate.py --incident-corpus docs/calibration/incidents.toml` passes. Each step below first adds its own case and shows that it fails |
| 0.2-B2 (done) | Gemini CLI: `hooks`, MCP servers, and tool commands in `.gemini/settings.json` | The Gemini launcher used by four of the campaigns is detected |
| 0.2-B3 (done) | Cursor: `.cursor/hooks.json` and `.cursor/mcp.json` | The MCP file of testmetest is detected; fixtures for both files; project hooks are `critical`, because Cursor [ships with workspace trust off](https://docs.grok.com/build/agents-window/agent/security) |
| 0.2-C1 (done) | Refresh README, SECURITY, and `explain` | Every command in the docs was run, except those that download a release, which 0.2-C3 runs |
| 0.2-C2 (done) | Calibrate on 100 recent changes from 20 repositories ([report](calibration/v0.2.0-report.md)). A new manifest lists each one as its base and its head, and includes branches behind `main`. Add an offline script that lists the entries to check again | The exit gates below pass |
| 0.2-C3 (published; install checked on Linux only) | Publish `v0.2.0`. **Maintainer:** require an approval in the `release` environment, sign and push the tag, publish the draft | `scripts/release-preflight.sh --pre-tag v0.2.0` passes **before** tagging; crates.io and GitHub Releases install on three systems |

**Exit gates, the same for every `0.x.0`:** 100% recall on fixtures and incidents, at most 2% false positives for `high` and `critical`, the budgets of ADR-0008 §1, and no **Decision** left open.

## v0.2.1 — Fixes and the Rest of the Launchers

| Step | Change | Done when |
|---|---|---|
| 0.2-D1 (done) | Use the lookup of A1 everywhere a path is compared with the database | The number of globs tried for one path does not grow with the number of entries |
| 0.2-D2 (done) | One hidden-character table for the database check and `EscapedText`; a frozen list of signal IDs | One test walks every Unicode code point; another fails if an ID disappears |
| 0.2-D3 (done) | Fix confusing CLI errors: find the repository from a subfolder, say "not a git repository" (exit `2`), accept `HEAD~1`, stay quiet when the reader closes the pipe | One CLI test for each case; bare repositories still work; a closed pipe never changes the exit code; no new dependency |
| 0.2-D4 (done; Cursor for `.vscode/tasks.json` deferred until a Cursor-specific source confirms folder-open task behaviour, see #121) | Three data PRs. `binding.gyp`, which npm builds during an install. Cursor as a second tool in the `.vscode/tasks.json` entry, because it does not ask before running the task. Cursor also [runs the hooks of `.claude/settings.json`](https://docs.grok.com/build/agents-window/reference/third-party-hooks) by default, and ships with workspace trust off, so it is a second tool there too. `.cursor/worktrees.json`, whose [setup commands](https://docs.grok.com/build/agents-window/configuration/worktrees) run when a worktree is created | The variant of Miasma that used `binding.gyp` is detected; a task that runs on folder open and a Claude Code project hook are `critical`; a fixture for `.cursor/worktrees.json`; the tests that need a `high` example use another file |
| 0.2-D5 (done) | Claude Code: helper commands (`statusLine`, `apiKeyHelper`, and the credential helpers), a closed list of dangerous `env` names, automatic approval of MCP servers, `headersHelper` in `.mcp.json` | One fixture for each key, and one that shows that an ordinary `env` value is not reported |
| 0.2-D6 (done) | **Decision:** files that only tell an agent to run something, such as the `.cursor/rules/*.mdc` that four of the campaigns used. They run nothing by themselves, so the schema needs a new fact before they can rank below real launchers | ADR-0005 records the answer, and the last file of those campaigns is reported |
| 0.2-D7 (done) | Lower memory use and review the tree limits | Each limit that changes has a test with the most expensive input it still accepts |
| 0.2-D8 (done) | Publish `v0.2.1` | As in 0.2-C3 |

## v0.3.0 — Inside Your Pull Request

### A. Our own workflows

| Step | Change | Done when |
|---|---|---|
| 0.3-A1 | No persisted credentials, timeouts, pinned `cargo-deny`, `CODEOWNERS` paths that exist, a dogfood job that compares from the merge base, release archives with fixed owner, order, and time | Two builds of the same commit produce the same Linux archive, and a branch behind `main` gets no findings for changes made on `main`. **Maintainer:** make `synvak-dogfood` and `publish-dry-run` required checks |
| 0.3-A2 | Checks that reject a new `#[ignore]` without an issue and a drop in the number of tests; PR size and sensitive paths in the job summary; issue forms | A test PR shows each one; no job needs write permission |
| 0.3-A3 | Weekly job: the property tests with many more cases, and the synthetic benchmark. The benchmark part is done: `.github/workflows/benchmark.yml` runs `scripts/bench.py` on synthetic scenarios weekly and by hand, and blocks no PR (see [benchmark design](calibration/benchmark-design.md)); the property-test volume is still pending | It runs on schedule and by hand, and blocks no PR |

### B. Output and policy for CI

| Step | Change | Done when |
|---|---|---|
| 0.3-B1 (done) | `text` says who runs it, when, and which command excerpt, before IDs and hashes | A hostile command cannot inject control characters and is cut at 120 characters |
| 0.3-B2 | `markdown` renderer | Injection tests for HTML, links, images, mentions, tables, and code fences; URLs cannot be clicked; always under 1 MiB |
| 0.3-B3 | `compact` renderer | Tests for GitHub workflow commands |
| 0.3-B4 | `--format markdown` and `--format compact` | CLI tests |
| 0.3-B5 | `--policy-from <rev>`: take `synvak.toml` and the date for `expires` from another revision ([ADR-0017](adr/0017-github-action-distribution.md) §4) | A branch that starts from an old commit cannot bring back an exception that `main` has removed |

### C. Release candidate and Action

The Action needs a published binary with these options, so the candidate comes first.

| Step | Change | Done when |
|---|---|---|
| 0.3-C1 | Version bump PR, then publish `v0.3.0-rc.1` | The preflight passes before tagging, and the draft is published |
| 0.3-C2 | **Maintainer:** create `synvak/synvak-action` with immutable releases and a tag ruleset. Then the Action with a verified download | A wrong checksum and an unknown version both fail, on Linux, macOS, and Windows |
| 0.3-C3 | Files compared from the merge base, policy from the base branch, and the step summary | Tests for a stale branch, a fork, a shallow clone, a merge queue, and a hostile branch name |
| 0.3-C4 | Guides for the Action and for AI agents | Every command in the guides was run |
| 0.3-C5 | Calibrate and publish `v0.3.0`; then add its checksum and release the Action; then move the dogfood job to both. **Maintainer:** accept the Marketplace agreement | The Action passes in a repository outside this one |

## v0.3.x — More Tools, in Small Batches

ADR-0011 allows meaningful database batches in patch releases, so these do not wait for `v0.4.0`. They go in this order unless a new campaign changes it.

| Step | Change | Done when |
|---|---|---|
| 0.3-D1 | Nested folders: `.claude/settings.json` and `.mcp.json` in subfolders, `package.json` of npm workspaces | Noise measured on the 20-repository corpus **before** merging |
| 0.3-D2 | `.pnpmfile.cjs` and the husky hooks that are missing | Fixtures for each file |
| 0.3-D3 | Follow more script references (X25): Node names without extension, folders with `index.js`, `npm run` chains, `cd dir && …`, `python -m`, devcontainer commands written as objects, MCP servers with a `cwd`, the `env` of the MCP entries that do not follow it yet, `${VAR:-default}` | One regression test for each form; the work stays inside the existing X25 budgets |
| 0.3-D4 | Other tools: Copilot hooks, OpenCode, Zed tasks, Codex hooks; `.codex/config.toml` by presence only | One PR for each one or two tools |
| 0.3-D5 | VS Code accuracy: tasks inside `*.code-workspace`, the missing TypeScript server keys, and no keys that a workspace cannot set | Each key checked in the VS Code source |
| 0.3-D6 | C6 (disabled TLS or signature checks), TOML only: a hostile 1 MiB test first, then key matching for TOML | If the parser is not bounded, C6 is dropped |

## v0.4.0 — A Lockfile for What a Repository May Run

One committed file lists everything in the repository that can run by itself. A pull request that adds something new does not pass unnoticed.

| Step | Change | Done when |
|---|---|---|
| 0.4-A1 | **Decision:** ADR for `capabilities.lock`: what one capability is, the format, how the `base` copy is trusted, and how a person accepts a new item without letting a PR approve itself | The ADR is merged |
| 0.4-A2 | `synvak lock` writes the file | Same bytes on three systems; no timestamps |
| 0.4-A3 | `synvak check` compares `head` with the lock from `base` | Editing the lock in the same PR never hides the new item |
| 0.4-A4 | Input for it in the Action, and a guide | Tested in this repository first |
| 0.4-B1 | C5 parser for `CODEOWNERS` ([ADR-0016](adr/0016-codeowners-semantics.md)) | Uncertain lines are never treated as safe |
| 0.4-B2 | C5 matcher with step limits | Worst-case test counted in steps |
| 0.4-B3 | C5 comparison and `SVK5007`, in one PR for files and one for rules | Noise measured from the PR branch on real `CODEOWNERS` changes **before** the ID is merged (ADR-0016 §6) |
| 0.4-C1 | SARIF 2.1.0 renderer | Validated against the official schema |
| 0.4-C2 | Optional SARIF upload in the Action | Off by default; the guide explains the extra permission |
| 0.4-D1 | Calibrate, candidate, release | The exit gates |

## v0.5.0 — Hidden Content

| Step | Change | Done when |
|---|---|---|
| 0.5-A1 | Hidden characters in files that AI agents read as instructions (`AGENTS.md`, `CLAUDE.md`, rules, skills) | Emoji and right-to-left languages do not trigger it |
| 0.5-A2 | Text-direction controls in source code | Noise measured on the multilingual corpus |
| 0.5-A3 | A script referenced by a trigger whose content does not match its extension | Reads a bounded part of the file |
| 0.5-B1 | Calibrate, candidate, release | The exit gates |

## v0.6.0 — Fewer Blind Spots

| Step | Change | Done when |
|---|---|---|
| 0.6-A1 | Ignore files (D1): an ADR with the differences between Git, Docker, and npm, then one PR for each | Compared with the real tools in development |
| 0.6-B1 | Lockfiles: only "this dependency now comes from another host or from Git", npm and pnpm first | A normal update produces no finding |
| 0.6-C1 | Combination rules (`6xxx`) for signals that matter together | Each rule comes from a real incident |
| 0.6-D1 | Calibrate, candidate, release | The exit gates |

## v1.0.0 — The Long-Term Contract

**Entry:** two versions in a row without breaking the CLI, the JSON, or an ID, and at least three repositories outside this project using `synvak`.

1. List every public contract in one page: commands, exit codes, `synvak.toml`, JSON, database schema, signal IDs.
2. Make the last breaking changes, each with an ADR.
3. Publish `v1.0.0-rc.1` and use it here, in the Action, and in the three outside repositories.
4. Release after 90 days without a report of something breaking.

## Documented Instead of Built

`diff` accepts any two trees, so these need no new command. See [Check before it runs](../README.md#check-before-it-runs).

- `synvak watch`: compare with the upstream branch before pulling. A `post-merge` hook can run `synvak diff ORIG_HEAD HEAD`, but it only informs: Git ignores its result.
- `pre-commit` mode: `synvak diff HEAD "$(git write-tree)"`.
- `synvak clone`: `git clone --no-checkout`, then `synvak audit`.

They become commands only if people who use these recipes hit a limit.

## Only If Users Ask

Reading packages and archives, C6 in INI and YAML, `--output` to several files, GitLab `CODEOWNERS`, full lockfile analysis for more ecosystems, a `synvak-mcp` crate, Homebrew core.

## Not Planned

Running or sandboxing code, malware detection, network lookups, language-specific lint suppressions (C1) and skipped tests (C2), HTML or PDF reports.
