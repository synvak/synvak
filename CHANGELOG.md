# Changelog

All notable changes to `synvak` will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html)
as specified in [ADR-0011](docs/adr/0011-release-system-and-strict-semver-policy.md).

## [0.2.2] - 2027-01-01

Reports Cursor project rules, makes text findings say who runs each command and when with a bounded excerpt, reduces unchanged strict JSON syntax errors in `diff` from high to medium, and packages the released binaries for npm.

> **Upgrading can change a CI result.** With `--fail-on low`, `.cursor/rules/**/*.mdc` files are new findings. With `--fail-on high`, an unchanged strict JSON file with a syntax error no longer fails `diff`.

### Added

- `agent.cursor.rules` (`low`): Cursor project rules instruct an agent but execute nothing by themselves.
- Database schema `1.1`: optional entry field `effect` (`direct_execution` by default, or `agent_instruction`). A `1.0` reader that ignores it sees `trigger = auto` with `gate = none` for this entry and may rank it higher than intended.
- npm packages with the released binaries and no install scripts, published after each release.

### Changed

- `text` now shows each database-entry finding as its entry title, `when:` (tool names and trigger/gate wording from the database, with conventional commands reading `when you run it`), `excerpt:` (a bounded command excerpt, with `(cut)` and singular/plural `+N more command(s)` markers), and `id:` before hashes; the scope header moved after the findings. When at least one excerpt is printed, `findings:` is followed by `excerpts can be incomplete; open the file before you trust it`. A `command` and its sibling `args` are shown as one excerpt, array-of-strings values are one JSON-escaped list item, plain strings starting with `[` or `"` after blanks are quoted, newlines and tabs stay escapes, and only runs of three or more blank characters collapse (including U+1680 and U+205F). `env` values are not excerpts, joining and blank collapsing are charged by bytes, and values that are not strings or arrays of strings are not shown. Findings without an entry keep their message and location before `id:`. JSON keeps its previous bytes for these findings: command excerpts are not written to `untrusted_snippet`; `report_schema_version` stays `1.0`.
- In `diff`, a strict JSON configuration file (such as `composer.json`) with a syntax error that the change does not touch is reported as `SVK9002` at `medium` instead of `high`. Changed files, JSONC files, exceeded limits, files that the tool may still read (a leading BOM, invalid UTF-8, an invalid string escape, or a control character in a string), and `critical` locations keep their severity.
- A configuration file that cannot be parsed is reported once, without the wrong message about script references.
- `synvak.toml` validation now rejects, and reports now escape, the Unicode shorthand and musical-symbol format controls `U+1BCA0–U+1BCA3` and `U+1D173–U+1D17A`; these ranges are part of the single hidden-character table shared by the database check and `EscapedText`.

### Fixed

- In `diff`, a text excerpt now names a newly added command (such as a second MCP server added to `.mcp.json`) instead of the unchanged command that appears first in the file. The count of additional commands is unchanged.

## [0.2.1] - 2026-12-31

Fixes CLI repository discovery and revision handling, reports new npm and Cursor launchers, and reduces false positives in `.gitattributes` and unchanged JSON launcher diffs.

> **Upgrading can change a CI result.** With `--fail-on`, `binding.gyp` (`pkg.npm.binding-gyp`, `medium`) and `.cursor/worktrees.json` (`agent.cursor.worktrees`, `critical`) are new findings. Claude Code hooks in `.claude/settings.json` and `.claude/settings.local.json` are now `critical` because Cursor runs them by default. An abandoned script-reference analysis (X25) now reports the highest severity of all matching entries.

### Added

- `pkg.npm.binding-gyp` (`medium`): a `binding.gyp` makes npm run `node-gyp rebuild` during install, and gyp runs `<!(...)`/`<!@(...)` command expansions (#120). The presence match cannot observe `gypfile: false` or explicit `install`/`preinstall` scripts.
- `agent.cursor.worktrees` (`critical`): `.cursor/worktrees.json` defines `setup-worktree`, `setup-worktree-unix`, or `setup-worktree-windows` shell commands or script paths that Cursor/Grok Build runs when it creates a worktree (#122).
- `diff` explains findings in changed JSON/JSONC launcher files when the matched command is unchanged: the message says `the launcher command is the same; other fields changed` and the changed top-level field names appear in `snippet` (#123).
- `scripts/noise-gate.py --release-latency` adds an opt-in strict latency verdict for typical diffs (at most 50 changed paths and 5 MiB; hard limit 1000 ms, soft target 200 ms) (#117).

### Changed

- Cursor is a second tool on `agent.claude.hooks`: Cursor loads `.claude/settings.json` and `.claude/settings.local.json` hooks by default and ships with workspace trust off, so matching Claude Code hooks are now `critical` (#121). The Cursor tool for `ide.vscode.tasks-folder-open` is not included yet (deferred in #121).
- The CLI finds the repository root from a subfolder; outside a repository it prints `synvak: not a git repository` and exits `2`, and bare repositories still work (#124).
- Revisions accept ancestor suffixes `~N` and `^N` (for example `HEAD~1`, `HEAD^`, and merge parents) without invoking host `git`; malformed or missing parents exit `2` (#124).
- Writing to a closed stdout pipe (`| head`) no longer prints an error or changes the exit code; other output write errors still exit `3` (#124).
- The noise gate validates report shape and binds each incident expectation to concrete findings, rejecting malformed reports and unrelated findings that only matched a signal, entry, or global severity separately (#116).
- `diff` separates tree identity from revision labels: distinct labels sharing a tree are analyzed normally (loading base `synvak.toml`, warnings, and fail-closed findings), while distinct tree ids with the same label are rejected (#118; test expectation updated in #127).
- Internal tests count tree size probes, blob reads, and symlink projection work per side through the engine (#128).

### Fixed

- JSONC duplicate keys are recorded in source order across nested objects, so retention at the 65-entry cap keeps the earliest duplicates (#115).
- Abandoning an X25 config (extraction/token/work/node budgets, resolution overflow, or a gitlink) preserves the highest severity of all script-capable entries matching that path instead of the entry currently processed (#119).
- A9 baseline subtraction compares `.gitattributes` rules with the trailing lines touching the same attribute property, so an unrelated earlier edit no longer re-reports unchanged rules; macro tails still require equal macros (#125).

## [0.2.0] - 2026-12-25

Detects the Gemini CLI and Cursor launchers in project settings, among them files that 2026 campaigns committed into repositories, adds a per-repository policy file (`synvak.toml`) read only from `BASE`, and reports `.gitattributes` rules that hide changes from review.

> **Upgrading can change a CI result.** A run that passed with `0.1.7` can now fail. With `--fail-on`, on a `.gemini/` or `.cursor/` file, on a `.gitattributes` rule (`SVK5006`) or a `.gitattributes` that cannot be analyzed (`SVK9002`), on any change to `synvak.toml` (`SVK9004`), or on a referenced script that is now followed. `.cursor/hooks.json` is `critical`. A `synvak.toml` already in the repository was ignored and now takes effect in `diff`, even without `--fail-on`: it can hide findings, set the threshold, or, if invalid, stop the run with exit code `2`.

### Security

- A report that reached the 5,000-finding cap no longer stops the analysis of autorun configs: thousands of lower-priority entries, such as escaping symlinks in a folder that sorts first, could keep `.vscode/tasks.json` or a projected config out of the report. That report was still marked as cut (`SVK9002`, `high`), so `--fail-on high` failed as it should (#90).

### Added

- `synvak.toml` in the repository root sets a default `fail_on` and `[[ignore]]` rules by database entry or signal, and by path, each with a `reason` and an optional `expires` date. `diff` reads it only from `BASE`, so a pull request cannot approve itself; `audit` never reads the file of the repository it checks (#91, #93, #95).
- `--config <PATH>` applies a policy file of your choice to `audit` or `diff`; in `diff` it replaces the one in `BASE` (#94).
- `SVK9004` (`high`): `diff` reports that `synvak.toml` was added, changed, removed, or replaced (#92, #93).
- `SVK9005` (`medium`): an `[[ignore]]` rule with `expires` was not applied because it has expired, is more than 365 days past the date of the `BASE` commit, or there is no commit date to compare with, as in `audit` (#95).
- `SVK9004` and `SVK9005` are kept when a long report is cut, and `SVK9xxx` signals cannot be ignored (#93, #108).
- `SVK5006`: `.gitattributes` rules that set a custom git driver or hide files from diff review, from `low` to `high` depending on the driver and the paths (#96, #97).

### Changed

- `agent.cursor.hooks` is the first `critical` entry. A submodule at `.cursor`, or a `.cursor/hooks.json` that cannot be read or that links outside the repository, is `critical` too, and so is the `SVK9002` marker of a cut report when a `critical` finding was dropped (#90, #106).
- When `--fail-on` is not given, the threshold is `fail_on` from the policy, if any; an explicit `--fail-on`, including `none`, wins. An invalid policy file, or a `--config` path that does not exist, exits with code `2` (#93, #94).
- `scope.config_source` can now be `base` or `cli` as well as `default`. `report_schema_version` stays `1.0` (#93, #94).
- Script references also follow `$GEMINI_PROJECT_DIR`, `$GEMINI_CWD`, `$CURSOR_PROJECT_DIR`, the PowerShell forms `$env:NAME` and `${env:NAME}` (also for `CLAUDE_PROJECT_DIR`), and `${/}` and `${pathSeparator}` as path separators, so changed scripts that were missed before are now reported (#105, #106).
- Database entries are looked up by file name, so large repositories are scanned faster with the same findings (#100).
- **Library API (incompatible):** `synvak_core::Report` has a new public field, `policy_fail_on`, and `EngineError` a new variant, `InvalidConfig`. In the `synvak` crate, `args::Invocation::fail_on` is now `Option<Option<Severity>>`, `Invocation` has a new field `config`, and `run::Failure` a new variant, `ConfigNotFound` (#92, #94).
- Calibration before release: the noise gate passed with 1 of 100 recent changes from 20 repositories reported as `high` or `critical`. None of the changes sampled touches a file that the Gemini CLI or Cursor entries read, so their noise is largely unmeasured (`docs/calibration/v0.2.0-report.md`).

### Database

- 24 entries, up from 18 (#105, #106):
  - `agent.gemini.hooks`, `agent.gemini.mcp-servers`, `agent.gemini.tool-commands`, and `agent.gemini.sandbox-image` for `.gemini/settings.json` (`high`).
  - `agent.cursor.hooks` for `.cursor/hooks.json` (`critical`) and `agent.cursor.mcp-servers` for `.cursor/mcp.json` (`high`).

## [0.1.7] - 2026-12-12

Security hardening and bug-fix release covering JSONC parser disagreements, VS Code case-insensitive `runOn` triggers, X25 script-indirection and file-mode `diff` bypasses, git repository opening and case-collision hardening, and tree-walk/snippet memory DoS budgets.

### Security

- Fail closed (`SVK9002`, sticky in `diff`) when Unicode line or paragraph separators (`U+2028`, `U+2029`) appear inside JSONC `//` line comments, preventing parser-disagreement bypasses across both VS Code (`json.ts`) and `@devcontainers/cli` (`node-jsonc-parser`) (#82).
- Match VS Code `runOptions.runOn` ASCII case-insensitively (`folderOpen`, `FolderOpen`, `FOLDEROPEN`) via the new `ignore_ascii_case` matcher flag on `ide.vscode.tasks-folder-open` (#83).
- Harden X25 local script indirection and file-mode `diff` comparisons: union physical and lexical path resolution (handling symlink `..` traversal, runtime-created directories, trailing `/` or `/.`, redundant slashes after project-root variables, and quoted Windows root paths), keep resolved targets alongside fail-closed `SVK9002`/`SVK9003` errors, report `100644 -> 100755` same-blob transitions on referenced scripts, and stop subtracting same-blob legacy or mode transitions in `diff` (#84).
- Harden git repository opening and path-collision handling: pre-check `objects/info/alternates` before opening `gix` (preventing FIFO hangs across regular `.git` directories, symlinks, bare repos, and linked worktrees without inspecting working-tree files), explicitly disable `refs.namespace` and enable `core.protectHFS`, `core.protectNTFS`, and `core.protectWindows` on all platforms, report `SVK5003` when symlink `..` escapes through a gitlink, and detect ASCII case-colliding directories (`SVK5002`, subtracting untouched pre-existing pairs in `diff`) (#85).
- Bound `SVK5001` duplicate-key and `SVK9003` skipped-entry snippets to `MAX_SNIPPET_CHARS` before escaping to prevent multi-GiB RAM amplification on deduplicated blobs, and retain findings in `FindingSink` by `(severity DESC, natural order ASC)` in `O(log MAX_FINDINGS)` so lower-severity or symlink floods cannot displace Tier-1 triggers, X25, or A7c findings (#86).
- Cap cumulative tree object bytes read during `walk` via `TreeStore::tree_size` (`MAX_TOTAL_TREE_BYTES`) to stop DAG-amplified tree bombs before inflating objects (#87), and enforce a per-tree symlink resolver segment budget without double resolution (#81).

### Fixed

- Exclude `.env.*.example`, `.env.*.sample`, and `.env.*.template` files from `SVK5005` sensitive-filename heuristics and classify legacy-mode PEM files by content (#80).

### Changed

- Enabling `core.protectWindows = true` on all platforms means repositories containing Windows-reserved reference names (such as a branch named `aux`) now fail closed with exit code `3` on Unix as well as Windows (#85).
- Consolidated release verification into `scripts/release-preflight.sh` across PR dry-runs, pre-tag checks, and release workflows, tightened CI dogfooding binary verification, and raised `synvak-db`'s `serde` version requirement from yanked `1.0.229` to `1.0.230` (#78, #79).

## [0.1.6] - 2026-12-09

Security hotfix ([GHSA-3xqp-348h-6x26](https://github.com/synvak/synvak/security/advisories/GHSA-3xqp-348h-6x26)): `0.1.4` and earlier could report zero findings for autorun configs reached through the paths below. Upgrade is recommended.

> **No `0.1.5` release exists.** The `v0.1.5` tag points at a `main` commit whose `CHANGELOG.md` still began with an empty `Unreleased` heading, so the release workflow's version check rejected it and no artifacts were built or published. Per ADR-0011, release tags are immutable and are never deleted or re-pointed, so the version was skipped instead.

### Security

- Symlinks whose resolution continues below a gitlink (submodule) now resolve to the new `Resolution::EntersGitlink` instead of `Dangling`, so catalog directories reached through multi-hop link chains into a submodule emit sticky `SVK9003`; gitlinks, or links to or into them, at catalog locations inside symlink-projected directories (`.devcontainer -> stage`, `stage/app`) do too. Ordinary submodules stay silent.
- Symlinks left unread once the per-tree 32 MiB target budget is spent resolve to `Resolution::Unanalyzed` (sticky `SVK9002`) instead of `InvalidTarget`, so `diff` can no longer treat them as unchanged.
- Entries with legacy regular-file modes such as `100664`, which git checks out as regular files, are analyzed as files (new `EntryKind::is_checkout_file`) in addition to `SVK5004`; other unknown modes are never subtracted in `diff`, and X25 fails closed (`SVK9002`) on configs whose symlink cannot be resolved to a file.
- `EscapedText` now escapes the interlinear annotation characters U+FFF9..U+FFFB.

### Changed

- Releases now publish to crates.io from GitHub Actions through Trusted Publishing (`publish-crates.yml`, triggered when the GitHub Release is published), with no stored API token (ADR-0011 amendment).
- `serde` updated to `1.0.230` in `Cargo.lock` because `1.0.229` was yanked (#75).

## [0.1.4] - 2026-12-08

First release published on crates.io (`synvak-db`, `synvak-core`, `synvak`). No analysis or output behavior changes: the embedded `db_sha256` is identical to `0.1.2`.

> **No `0.1.3` release exists.** The `v0.1.3` tag was pushed by mistake on an unmerged pull-request commit (`4c6b480`), outside `main`. The release workflow's tag guard rejected it, so no artifacts were built or published. Per ADR-0011, release tags are immutable and are never deleted or re-pointed, so the version was skipped instead.

### Changed

- The CLI package is renamed `synvak-cli` -> `synvak` (binary name unchanged) so `cargo install synvak` works once published.
- The open database moved from `db/` to `crates/synvak-db/db/` so the `synvak-db` crate embeds it when packaged; format, schema, and CC0-1.0 dedication are unchanged (ADR-0004, ADR-0005 amendments).
- All three crates carry crates.io metadata, README, and license files; CI runs `cargo publish --dry-run --workspace` on every change (#71).
- CI dogfooding now runs the pinned, SHA-256 verified `v0.1.2` release binary.

## [0.1.2] - 2026-12-07

### Security

- Kept `Resolution::TooManyHops` and `Resolution::Unanalyzed` symlinks strictly fail-closed and sticky in `diff()`, and recorded `TooManyHops`/`Unanalyzed` initial directory symlinks in `virtual_paths` `budget_exceeded` (`SVK9002`) so long symlink chains cannot mask newly added autorun payloads (#66).
- Added deterministic ASCII case-folding fallback for `Dangling` symlinks (`Resolution::CaseFolded` emits `SVK5003` and projects/analyzes the target; `Resolution::CaseAmbiguous` fails closed with sticky `SVK9002`), closing macOS/Windows case-insensitive symlink fail-open bypasses (#67).
- Bounded X25 command tokenization and JSON matcher evaluation under git blob deduplication by memoizing `matches_entry` and token extraction per `(blob_id, mode, entry_id)`, capping `tokenize()` passes and union, short-circuiting on budget exhaustion, and capping X25 overflow with a sticky `<repository>` `SVK9002` sentinel (#68).
- Emitted sticky `SVK9003` when a gitlink (submodule) or symlink into a gitlink occupies a literal catalog directory prefix (`.vscode`, `.devcontainer`, `.claude`, etc.) while keeping ordinary submodules silent (#69).

### Changed

- Rewrote `README.md` with verified CLI outputs, `SHA256SUMS` + `gh attestation verify` instructions, and the 18-entry `db/` table (#61).
- Added CI dogfooding (`synvak-dogfood`) using a pinned, SHA-256 verified release binary (#62), a read-only `release-dry-run.yml` workflow for release/packaging PRs, and upgraded SHA-pinned GitHub Actions to Node 24 releases (#64).
- Added a pinned 20-repository OSS calibration manifest (`docs/calibration/v0.1.1-oss-manifest.json`), independent inert incident corpus (`docs/calibration/incidents.toml`), and reproducible calibration report (`docs/calibration/v0.1.1-report.md`) (#63).
- Amended ADR-0014 (CI-first `v0.2.0`), ADR-0009 (Tier 1 `UNANALYZED` must not downgrade `Critical`), and ADR-0007 §1.5 (`gix` overrides and `stderr`-only `.git/config` diagnostic wording) (#65).

## [0.1.1] - 2026-12-07

### Fixed

- Fixed the CycloneDX SBOM step in `.github/workflows/release.yml` by passing a directory containing `Cargo.lock` to `anchore/sbom-action` and disabling its automatic release-asset upload (`v0.1.0` tag remained unpublished due to this CI failure; tags are immutable per ADR-0011).

## [0.1.0] - 2026-12-07

### Security

- Isolated git object reading via `gix` without executing analyzed code, following host symlinks outside the repository tree, or reading untrusted git configuration (ADR-0007), with explicit API overrides disabling `refs/replace/` (`core.useReplaceRefs=false`) and capping delta-base and object-cache allocations (`gitoxide.objects.allocLimit`, `gitoxide.objects.cacheLimit`) even under `Trust::Full`.
- Fail-closed rejection of SHA-256 repositories and git alternates (`exit 2`), sticky fail-closed `SVK9002`/`SVK9003` findings in `diff()`, decoupled `base`/`head` JSON parse budgets, and bounded depth, segment/path bytes, symlink target bytes, JSON AST node count, and duplicate-key retention.
- Unified bounded recursive directory-symlink projection shared across tree analysis and X25 indirection, plus a union POSIX-escape + naive tokenizer resisting quote-desync bypasses.
- Header-only `blob_size()` checks for `FilePresence` and `JsonCache` pre-inflation budgeting, negative `BudgetExceeded` memoization, and object-id deduplication for symlink targets and Tier 2 `*.pem` inspection.
- Output escaping (`EscapedText`) for ANSI sequences, bidirectional/invisible Unicode controls, and GitHub Actions workflow commands, with structural separation of untrusted fields in JSON output. *(Corrected on 2026-12-23: this note also listed Markdown links, images, and URLs, but no version has disabled them.)*
- Hardened release workflow with SHA-pinned GitHub Actions, isolated write permissions in the `release` environment, `SHA256SUMS`, CycloneDX SBOM, and GitHub Artifact Attestations (SLSA provenance).

### Added

- Unified `diff(base, head)` and `audit(head)` deterministic analysis engine (`synvak-core`) with bit-for-bit identical output across Linux, macOS, and Windows (ADR-0006).
- CLI (`synvak-cli`) with `audit`, `diff`, `explain`, `--format text|json`, `--fail-on`, `--color`, `--repo`, and documented exit codes `0..=3` (ADR-0009).
- Analyzers for autorun database matches (`SVK1xxx`), executable mode transitions (`A7c`), symlink anomalies (`X6`), JSON/JSONC duplicate keys (`X22`), direct local script indirection (`X25`), and sensitive filename heuristics (`D2a`).
- Canonical RFC 8785 `synvak-db.json` compiler and `export_db` example for release distribution (`synvak-db`).
- `cargo-binstall` package metadata in `synvak-cli`.

### Database

- Initial v1 open database (`db/`, CC0-1.0) with 18 evidence-backed autorun and trust-expansion entries and inert virtual-tree fixtures across `agent`, `build`, `ide`, `pkg`, `shell`, and `vcs`:
  - `agent.claude.hooks`, `agent.claude.mcp-servers`
  - `build.make.makefile`
  - `ide.devcontainer.lifecycle-hooks`, `ide.neovim.exrc`, `ide.vscode.mcp-servers`, `ide.vscode.settings-exec`, `ide.vscode.tasks-folder-open`
  - `pkg.cargo.build-script`, `pkg.cargo.config-override`, `pkg.composer.scripts`, `pkg.npm.install-scripts`, `pkg.python.conftest`, `pkg.python.setup-py`
  - `shell.direnv.envrc`, `shell.mise.config`
  - `vcs.husky.git-hooks`, `vcs.precommit.config`
