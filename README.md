# synvak

[![CI](https://github.com/synvak/synvak/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/synvak/synvak/actions/workflows/ci.yml)
[![Release](https://img.shields.io/github/v/release/synvak/synvak)](https://github.com/synvak/synvak/releases/latest)
[![License: MIT OR Apache-2.0](https://img.shields.io/badge/license-MIT%20OR%20Apache--2.0-blue.svg)](#license)

**An offline, deterministic security scanner for repository files that run code or expand trust without an explicit command, and the open database that describes them.**

Opening a folder, entering a directory, or installing dependencies can execute code that lives in the repository. `synvak` reads git objects as untrusted data, never executes them, and reports what would run automatically — including what a pull request or branch newly introduces.

## Check before it runs

`synvak` reads Git objects, so it can check files before Git writes them to your folder. Except for the first command, run these from the root of the repository, in bash or zsh (Git Bash on Windows).

**A repository you do not know**

```sh
git clone --no-checkout <url> repo && synvak audit --repo repo
```

If you are happy with the result, `git -C repo checkout` writes the files.

**Before pulling**

```sh
git fetch && synvak diff HEAD "$(git rev-parse '@{upstream}')"
```

Then use `git merge '@{upstream}'` instead of `git pull`, which could bring newer commits that you have not checked.

**A pull request, here number 123 into `main`**

```sh
git fetch origin main +pull/123/head:refs/pr/123 &&
  synvak diff "$(git merge-base origin/main refs/pr/123)" refs/pr/123
```

**Before committing what an AI agent changed**

```sh
git add -A && synvak diff HEAD "$(git write-tree)"
```

This stages every change. Files that Git ignores are not checked; `git status --ignored` lists them.

To stop a script or a Git hook, add `--fail-on medium`: `synvak` then exits with `1` when a finding has that severity or a higher one. npm install scripts are `medium`, so `--fail-on high` lets them pass.

## Contents

- [Check before it runs](#check-before-it-runs)
- [Why synvak](#why-synvak)
- [Installation](#installation)
- [Usage](#usage)
- [Your own rules: `synvak.toml`](#your-own-rules-synvaktoml)
- [What synvak detects](#what-synvak-detects)
- [The open database](#the-open-database)
- [How it works](#how-it-works)
- [Design principles](#design-principles)
- [Roadmap](#roadmap)
- [Security](#security)
- [When synvak is not the right tool](#when-synvak-is-not-the-right-tool)
- [Contributing](#contributing)
- [Name](#name)
- [License](#license)

## Why synvak

Many developer tools run code from files inside a repository with no explicit command from you:

- **`.vscode/tasks.json`** with `runOptions.runOn: "folderOpen"`: VS Code runs the task when the folder is opened, once the workspace is trusted and automatic tasks are allowed (`ide.vscode.tasks-folder-open`).
- **`.claude/settings.json`** / **`.mcp.json`**: AI coding agents can run shell hooks or spawn local MCP servers configured by the repository; Cursor also loads Claude Code project hooks by default and ships with workspace trust off (`agent.claude.hooks`, `agent.claude.mcp-servers`).
- **`.cursor/hooks.json`**: Cursor runs project hooks without a separate trust step; one kind runs when the workspace is opened (`agent.cursor.hooks`).
- **`.gemini/settings.json`**: Gemini CLI runs project hooks once the folder is trusted (`agent.gemini.hooks`).
- **npm lifecycle scripts** in `package.json` run during `npm install` (`pkg.npm.install-scripts`).
- **`.envrc`** files are loaded by `direnv` when you enter the directory, once allowed (`shell.direnv.envrc`).

`synvak` treats every audited repository and every pull-request `head` as attacker-controlled. It is built around three ideas:

1. **An open, neutral database** ([`crates/synvak-db/db/`](crates/synvak-db/db/), CC0-1.0) of objective facts backed by primary evidence, reusable by other scanners, editors, and agents ([ADR-0005](docs/adr/0005-open-database-format-and-schema.md)).
2. **Change-aware analysis.** One engine answers both "what in this tree runs automatically?" (`audit`) and "what did this change add or modify?" (`diff`), because `audit(head)` is implemented as `diff(empty_tree, head)` ([ADR-0004](docs/adr/0004-architecture-and-project-layout.md)).
3. **Deterministic verdicts.** For a given version, report bytes are a pure function of the inputs — bit-for-bit identical on Linux, macOS, and Windows regardless of `TZ`, `LC_ALL`, working directory, or thread count ([ADR-0006](docs/adr/0006-determinism-contract-and-testing-strategy.md)).

## Installation

### Prebuilt binaries (GitHub Releases)

Download the archive for your platform from the [latest GitHub Release](https://github.com/synvak/synvak/releases/latest):

- Linux: `synvak-v0.2.1-x86_64-unknown-linux-musl.tar.gz`, `synvak-v0.2.1-aarch64-unknown-linux-musl.tar.gz`
- macOS: `synvak-v0.2.1-x86_64-apple-darwin.tar.gz`, `synvak-v0.2.1-aarch64-apple-darwin.tar.gz`
- Windows: `synvak-v0.2.1-x86_64-pc-windows-msvc.zip`

Each release also publishes `SHA256SUMS`, a CycloneDX SBOM (`synvak-v0.2.1.cdx.json`), GitHub Artifact Attestations (SLSA build provenance), and the canonical `synvak-db.json` snapshot.

Verify checksums:

```sh
sha256sum -c SHA256SUMS --ignore-missing
```

Verify SLSA build provenance with the GitHub CLI:

```sh
gh attestation verify synvak-v0.2.1-x86_64-unknown-linux-musl.tar.gz --repo synvak/synvak
```

### Build from source

Requires the Rust toolchain pinned in [`rust-toolchain.toml`](rust-toolchain.toml) (Rust `1.100.0`, also the MSRV):

```sh
git clone https://github.com/synvak/synvak.git
cd synvak
cargo build --release --locked -p synvak
```

The compiled binary is written to `target/release/synvak`.

### From crates.io

Starting with `v0.1.4`, the CLI is published on crates.io as [`synvak`](https://crates.io/crates/synvak). Build it from source with the pinned MSRV toolchain, or let [`cargo-binstall`](https://github.com/cargo-bins/cargo-binstall) fetch the matching prebuilt GitHub Release archive:

```sh
cargo install synvak --locked
cargo binstall synvak
```

## Usage

```text
Usage: synvak <command> [options]

Commands:
  audit [REV]           Analyze every file in REV (default: HEAD)
  diff <BASE> [HEAD]    Analyze what HEAD (default: HEAD) adds to BASE
  explain <ID>          Describe a signal (SVK1001) or a db entry id
  help                  Print this help
  version               Print the version

Revisions accept a full object id, a reference name (HEAD, main, v1.0,
refs/heads/main), or ancestor suffixes ~N and ^N (HEAD~1, HEAD^).

Options:
  --format <text|json>  Output format on stdout (default: text)
  --fail-on <SEVERITY>  Exit 1 if a finding is at least SEVERITY:
                        none, info, low, medium, high, critical
                        (default: policy fail_on, or none)
  --config <PATH>       Use an explicit synvak.toml policy file
                        (replaces base synvak.toml; audit reads no
                        policy without it)
  --color <WHEN>        Color text output: never, auto, always
                        (default: auto; NO_COLOR disables auto)
  --repo <PATH>         Repository to analyze (default: .)
                        Parent folders are searched for .git
  -h, --help            Print this help
  -V, --version         Print the version

Exit codes: 0 ok, 1 findings at or above --fail-on, 2 usage, config, or
repository error, 3 fatal I/O error.
```

### Audit a repository (`synvak audit`)

```sh
synvak audit HEAD
```

Example output on `synvak` itself:

```text
synvak audit: 1 finding (1 medium)

findings:
  [medium] crates/synvak-db/build.rs
      Cargo build.rs compiles and runs host Rust code before crate compilation
      when:  cargo: when you run it
      id:    SVK1001 pkg.cargo.build-script

scope:
  mode:          audit
  head_oid:      ba2cb2f62f3f681e96fcadd327bada4250c5ea04
  files_scanned: 210
  files_skipped: 0
  db_sha256:     9621bbb4441b3f4d2519259a104af88b10f72c49a06813bd2277124a755aa5b2
  config_source: default
```

### Diff two revisions (`synvak diff`)

```sh
synvak diff main HEAD --fail-on high
```

Example output when a commit adds `.vscode/tasks.json` with `runOptions.runOn: "folderOpen"` and `command: "node scripts/setup.js"`:

```text
synvak diff: 1 finding (1 high)

findings:
excerpts can be incomplete; open the file before you trust it
  [high] .vscode/tasks.json
      VS Code task runs on folder open
      excerpt:  node scripts/setup.js
      when:  vscode: automatically, once the folder is trusted
      id:    SVK1001 ide.vscode.tasks-folder-open

scope:
  mode:          diff
  base_oid:      752de76f90f1bf493faaa5082bf2dcaae184f353
  head_oid:      577a6f7605a74e3b82ab8e378dc3e1c4b17f74ce
  files_scanned: 2
  files_skipped: 0
  db_sha256:     9621bbb4441b3f4d2519259a104af88b10f72c49a06813bd2277124a755aa5b2
  config_source: default
```

Pass `--format json` for canonical, machine-readable output with untrusted fields structurally separated. Command lines in `text` are excerpts, labelled `excerpt:` under a notice that they can be incomplete; command excerpts are not placed in JSON `untrusted_snippet`.

### Explain a signal or database entry (`synvak explain`)

```sh
synvak explain ide.vscode.tasks-folder-open
```

```text
ide.vscode.tasks-folder-open: VS Code task runs on folder open
kind:     synvak-db entry (reported as SVK1001)
status:   active
severity: high

A task in .vscode/tasks.json with runOptions.runOn set to folderOpen runs when the containing folder is opened. Automatic tasks never run in an untrusted workspace; with the default task.allowAutomaticTasks = off, VS Code prompts once per workspace to allow or disallow them.

case_sensitive: false
evidence:
  - checked_at: 2026-12-05, kind: official_doc, url: https://code.visualstudio.com/docs/debugtest/tasks
  - checked_at: 2026-12-05, kind: official_doc, url: https://code.visualstudio.com/docs/editing/workspaces/workspace-trust
  - checked_at: 2026-12-11, kind: source_code, url: https://github.com/microsoft/vscode/blob/main/src/vs/workbench/contrib/tasks/common/taskConfiguration.ts
execution_context: host
format: jsonc
match:
  - ignore_ascii_case: true, kind: key_equals, selector: [tasks, [], runOptions, runOn], values: [folderOpen]
paths: [.vscode/tasks.json]
platforms: [linux, macos, windows]
script_ref_fields: [[tasks, [], command], [tasks, [], args, []], [tasks, [], windows, command], [tasks, [], linux, command], [tasks, [], osx, command]]
tools:
  - gate: trust, name: vscode, trigger: auto_after_consent
```

You can also inspect any signal ID directly, e.g. `synvak explain SVK1001` or `synvak explain SVK9002`.

### Your own rules: `synvak.toml`

New in `v0.2.0`: earlier versions ignore this file.

A `synvak.toml` in the root of the repository sets the default threshold and hides findings by database entry or signal, and by path:

```toml
fail_on = "high"

[[ignore]]
db_entry_id = "pkg.npm.install-scripts"
paths = ["package.json"]
expires = "2027-06-30"
reason = "Our own build step, reviewed"
```

**A rule does not look at the content.** While it applies, a later change to the same file stays hidden too, even a harmful one. Keep rules few and narrow, and set `expires`.

- `diff` reads the file only from `BASE`, so a pull request cannot approve itself. Changing the file is itself a finding (`SVK9004`), which is kept even when a long report is cut. A report that was cut also has `SVK9002`.
- `audit` does not read the file of the repository it checks. To use one, pass it with `--config <PATH>`, which also works with `diff` and replaces the file in `BASE`.
- `--fail-on` on the command line wins over `fail_on`.
- Each `[[ignore]]` needs a `reason`, and a `db_entry_id` or a `signal_id`. With only a `signal_id`, `paths` is also required. `paths` are globs from the root of the repository, and upper and lower case matter.
- `expires` is the last day a rule applies. It is compared with the date of the `BASE` commit, not with today, and can be at most 365 days after it. A rule that has expired, or that has no date to compare with, is not applied and is reported (`SVK9005`). `audit` never has that date, so leave `expires` out of a file used there.
- `SVK9xxx` signals cannot be hidden.
- The file may not contain `{`, not even in a comment. If the file in `BASE` is not valid, `diff` stops with exit code `2`; use `--config` with a corrected copy until the fix is merged.

### Exit codes

| Code | Meaning |
| --- | --- |
| `0` | Success; no finding meets the `--fail-on` threshold (default: `fail_on` from the policy, or `none`) |
| `1` | One or more findings meet or exceed `--fail-on` |
| `2` | Usage, configuration, or git repository/revision error (e.g., SHA-256 repository or git alternates) |
| `3` | Fatal environment or I/O error |

Fatal errors (`2`, `3`) always take precedence over `0` and `1` ([ADR-0009](docs/adr/0009-output-formats-exit-codes-and-signal-ids.md)).

## What synvak detects

`synvak.toml` and `--config`, `SVK5006`, `SVK9004`, `SVK9005`, the `agent.gemini.*` entries, and `agent.cursor.hooks` and `agent.cursor.mcp-servers` are new in `v0.2.0`; `agent.cursor.worktrees` and `pkg.npm.binding-gyp` are new in `v0.2.1`; `agent.cursor.rules` is on `main` and not released yet.

Signal IDs are permanent and opaque (`SVK1001`–`SVK9999`), never deleted or reused:

| Signal | What it detects |
| --- | --- |
| `SVK1001` | File matches a `synvak-db` autorun or trust-expansion entry, including in-place modifications and direct local script indirection (X25) |
| `SVK5001` | Duplicate keys in JSON/JSONC configuration files (X22), which can cause parser disagreement |
| `SVK5002` | ASCII case collisions between paths in the same tree |
| `SVK5003` | Symlink resolution anomalies: escaping the repo root, symlink loops, hop-limit overflow, or broken targets (X6) |
| `SVK5004` | Unknown git file modes and executable configuration files; in `diff`, also a path that changes type (`Regular`/`Executable` <-> `Symlink`/`Gitlink`) (A7c) |
| `SVK5005` | Sensitive/credential filename heuristics, with PEM public-certificate exclusion vs private-key detection (D2a) |
| `SVK5006` | `.gitattributes` rules that hide changes from review or set a custom git driver (A9) |
| `SVK9002` | Unanalyzed or budget-exceeded file (fail-closed; sticky across `diff`) |
| `SVK9003` | Skipped or budget-exceeded tree entry (fail-closed; sticky across `diff`) |
| `SVK9004` | `synvak.toml` added, changed, or removed in a `diff` |
| `SVK9005` | `[[ignore]]` rule that has expired, lasts too long, or has no date to compare with |

## The open database

An entry is included only if it **executes code or expands trust without an explicit user command**, or only instructs an AI agent (`effect = "agent_instruction"`, reported as `low`). Entries record verifiable facts with primary evidence, never `synvak`'s severity opinions ([ADR-0005](docs/adr/0005-open-database-format-and-schema.md)).

The database has **31 evidence-backed entries** across 6 categories. Each release also exports them as canonical RFC 8785 [`synvak-db.json`](https://github.com/synvak/synvak/releases/latest):

| Category | Entries |
| --- | --- |
| `agent` | `agent.claude.dangerous-env`, `agent.claude.helper-commands`, `agent.claude.hooks`, `agent.claude.mcp-approvals`, `agent.claude.mcp-headers-helper`, `agent.claude.mcp-servers`, `agent.cursor.hooks`, `agent.cursor.mcp-servers`, `agent.cursor.rules`, `agent.cursor.worktrees`, `agent.gemini.hooks`, `agent.gemini.mcp-servers`, `agent.gemini.sandbox-image`, `agent.gemini.tool-commands` |
| `build` | `build.make.makefile` |
| `ide` | `ide.devcontainer.lifecycle-hooks`, `ide.neovim.exrc`, `ide.vscode.mcp-servers`, `ide.vscode.settings-exec`, `ide.vscode.tasks-folder-open` |
| `pkg` | `pkg.cargo.build-script`, `pkg.cargo.config-override`, `pkg.composer.scripts`, `pkg.npm.binding-gyp`, `pkg.npm.install-scripts`, `pkg.python.conftest`, `pkg.python.setup-py` |
| `shell` | `shell.direnv.envrc`, `shell.mise.config` |
| `vcs` | `vcs.husky.git-hooks`, `vcs.precommit.config` |

Each entry is a TOML file under `crates/synvak-db/db/entries/<category>/<id>.toml` (see [`ide.vscode.tasks-folder-open.toml`](crates/synvak-db/db/entries/ide/ide.vscode.tasks-folder-open.toml)) paired with inert virtual-tree fixtures in `crates/synvak-db/db/fixtures/<id>/fixture.toml` using harmless payloads (`echo synvak-fixture`), so cloning or opening this repository never triggers autorun.

```mermaid
flowchart LR
    accTitle: synvak open database build and validation
    accDescr: Entry TOML files are embedded by build.rs without parsing or network access, validated at load time, and compiled to canonical JSON with a SHA-256 digest. In CI, db-validate checks that every entry has inert fixtures with matching and non-matching cases.
    e["crates/synvak-db/db/entries/*/*.toml"] --> b["build.rs: embed only<br/>no parsing, no network"]
    b --> v["Load + validate<br/>schema, ADR-0005 rules,<br/>hidden-character check"]
    v --> j["Canonical RFC 8785 JSON<br/>+ SHA-256 (db_sha256)"]
    x["crates/synvak-db/db/fixtures/*/fixture.toml<br/>inert virtual files"] --> t["db-validate CI check<br/>≥1 match and ≥1 no_match case"]
    v --> t
    j --> rel["GitHub Release<br/>synvak-db.json"]
```

The database is dedicated to the public domain under [CC0-1.0](crates/synvak-db/db/LICENSE).

## How it works

`synvak` is three crates with compiler-enforced dependency direction ([ADR-0004](docs/adr/0004-architecture-and-project-layout.md)):

```mermaid
flowchart LR
    accTitle: synvak crate dependency direction
    accDescr: synvak-cli depends on synvak-core, which depends on synvak-db. Nothing depends upward. synvak-db embeds the db directory at build time.
    cli["synvak-cli<br/>thin CLI, exit codes"] --> core["synvak-core<br/>pure deterministic engine"]
    core --> db["synvak-db<br/>schema, validation, embedded DB"]
    dbdir[("db/ entries<br/>CC0-1.0")] -. "embedded at build time" .-> db
```

Analysis pipeline:

```mermaid
flowchart TD
    accTitle: synvak analysis pipeline
    accDescr: audit is diff against an empty tree. Trees are read from git objects through a TreeStore, walked metadata-only into sorted paths, symlinks are resolved inside the tree, analyzers match against the embedded database, and findings are rendered through EscapedText.
    audit["audit(head)"] -->|"= diff(empty_tree, head)"| diff["diff(base, head)"]
    diff --> store["TreeStore<br/>isolated gix store or in-memory store"]
    store --> walk["Metadata-only walk<br/>sorted paths + skipped list<br/>depth, entry, and byte budgets"]
    walk --> sym["Symlink resolution & projection<br/>inside the tree, never host FS"]
    sym --> an["Analyzers (db, X6, X22, X25, A7c, A9, D2a)"]
    dbx[("Embedded open DB")] --> an
    an --> f["Findings in strict total order<br/>sticky fail-closed SVK9002/SVK9003"]
    f --> r["Renderers via EscapedText<br/>text, json"]
```

## Design principles

- **Deterministic by contract** ([ADR-0006](docs/adr/0006-determinism-contract-and-testing-strategy.md)). Ordered maps (`BTreeMap`/`BTreeSet`) only, no wall-clock time (`SystemTime`/`Instant` banned in `clippy.toml`), and zero floating point in `synvak-core` and `synvak-db`. CI runs a cross-OS determinism matrix on every pull request.
- **Untrusted input, never executed** ([ADR-0007](docs/adr/0007-self-security-and-supply-chain.md)). Repositories are opened via `gix` in isolated mode: system, user, and environment configuration (`GIT_*`) is ignored, `include`/`includeIf` are not followed, `core.useReplaceRefs` and `refs.namespace` are explicitly disabled, `core.protectHFS`/`protectNTFS`/`protectWindows` are enabled across all platforms, and object/delta allocation limits are enforced even under `Trust::Full`. SHA-256 repositories and git alternates (checked before opening `gix`) are rejected fail-closed (`exit 2`). Object sizes are checked from headers before inflating blobs or trees.
- **Fail-closed budgets.** Nesting depth, segment/path bytes, cumulative tree-walk bytes, symlink hops, target bytes, and resolver segments, JSON AST node count, duplicate-key retention and snippets, and X25 indirection work are all bounded. Exceeded budgets emit `SVK9002`/`SVK9003` and stay sticky in `diff` — unanalyzed input is never treated as unchanged.
- **Safe output** ([ADR-0009](docs/adr/0009-output-formats-exit-codes-and-signal-ids.md)). Untrusted strings reach output only through `EscapedText`, which neutralizes ANSI escape sequences, bidi/invisible Unicode controls, and GitHub Actions workflow commands. Links and URLs are not disabled.
- **`#![forbid(unsafe_code)]` and minimal audited dependencies.** All crates forbid `unsafe`, `serde_yaml` is banned, `Cargo.lock` is committed, and `cargo deny` enforces license, source, and advisory checks.

The [ADR index](docs/adr/README.md) is the source of truth for architectural decisions.

## Roadmap

| Version | What it brings |
| --- | --- |
| `v0.3.0` | A GitHub Action that shows, in your pull request, which commands would run; then more tools |
| `v0.4.0` | A lockfile for what a repository may run, `CODEOWNERS` weakening, and SARIF |
| `v0.5.0` | Hidden characters and files that are not what their extension says |
| `v0.6.0` | Ignore files, lockfile source changes, and combined signals |
| `v1.0.0` | Frozen CLI, exit codes, schemas, and signal IDs |

Every step, and how we know it is done, is in [docs/roadmap.md](docs/roadmap.md). Past releases are in [CHANGELOG.md](CHANGELOG.md). No version ships before passing its recall and noise gates ([ADR-0014](docs/adr/0014-phased-roadmap-and-noise-validation-gates.md)).

## Security

`synvak` assumes the audited repository and pull-request `head` are fully attacker-controlled. [SECURITY.md](SECURITY.md) describes the threat model, invariants, and trust boundaries.

Please report vulnerabilities privately through GitHub Security Advisories, not public issues.

## When synvak is not the right tool

- It does not run or sandbox code, and it does not detect malware behavior at runtime.
- It is not an online vulnerability or advisory scanner; it works offline.
- It is not a secrets scanner.
- It does not know every tool yet. Cursor rules, Codex, and npm workspaces come later ([roadmap](docs/roadmap.md)). No findings does not mean the repository is safe.
- Local hooks cannot stop a process running with your own permissions. Enforcement requires CI status checks on protected branches.

## Contributing

Contributions are welcome. Start with [CONTRIBUTING.md](CONTRIBUTING.md), then [AGENTS.md](AGENTS.md) for invariants and [docs/adr/](docs/adr/README.md) for architectural rationale.

## Name

*synvak* comes from Norse *Syn*, guardian of the hall doors, and *vaka*/*vakt*, "watch" or "guard" ([ADR-0015](docs/adr/0015-project-name-and-trademark-verification.md)).

## License

The code is licensed under either of [MIT](LICENSE-MIT) or [Apache-2.0](LICENSE-APACHE), at your option. The database in [`crates/synvak-db/db/`](crates/synvak-db/db/) is licensed under [CC0-1.0](crates/synvak-db/db/LICENSE) ([ADR-0003](docs/adr/0003-licensing-code-and-database.md)).

Unless you explicitly state otherwise, any contribution outside `crates/synvak-db/db/` intentionally submitted for inclusion in synvak by you, as defined in the Apache-2.0 license, shall be dual licensed as above, without any additional terms or conditions. Contributions to `db/` are dedicated under CC0-1.0.
