# synvak

[![CI](https://github.com/synvak/synvak/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/synvak/synvak/actions/workflows/ci.yml)
[![License: MIT OR Apache-2.0](https://img.shields.io/badge/license-MIT%20OR%20Apache--2.0-blue.svg)](#license)

**An offline, deterministic security scanner for repository files that run code or expand trust without an explicit command, and the open database that describes them.**

Opening a folder, entering a directory, or installing dependencies can execute code that lives in the repository. synvak reads git objects as untrusted data, never runs them, and reports what would execute automatically, including what a pull request newly introduces.

> [!IMPORTANT]
> synvak is pre-release. Phase 1 (`v0.1.0`) is in progress: the open database, its validator, and the git tree reader exist; the `audit`, `diff`, and `explain` commands do not yet. No binaries are published. See [Status and roadmap](#status-and-roadmap).

## Contents

- [Why synvak](#why-synvak)
- [Highlights](#highlights)
- [Status and roadmap](#status-and-roadmap)
- [Installation](#installation)
- [Planned interface](#planned-interface)
- [How it works](#how-it-works)
- [The open database](#the-open-database)
- [Design principles](#design-principles)
- [Security](#security)
- [When synvak is not the right tool](#when-synvak-is-not-the-right-tool)
- [Contributing](#contributing)
- [Name](#name)
- [License](#license)

## Why synvak

Many developer tools run code from files inside a repository with no command from you. Three examples already in the database:

- **`.vscode/tasks.json`** with `runOptions.runOn: "folderOpen"`: VS Code runs the task when the folder is opened, once the workspace is trusted and automatic tasks are allowed. Entry `ide.vscode.tasks-folder-open`.
- **npm lifecycle scripts** in `package.json` run during `npm install`. Entry `pkg.npm.install-scripts`.
- **`.envrc`** files are loaded by direnv when you enter the directory, once allowed. Entry `shell.direnv.envrc`.

synvak treats every audited repository and every pull-request `head` as attacker-controlled. It is built around three ideas:

1. **An open, neutral database** ([`db/`](db/), CC0-1.0) of objective facts backed by primary evidence, reusable by other scanners, editors, and agents ([ADR-0005](docs/adr/0005-open-database-format-and-schema.md)).
2. **Change-aware analysis.** One engine answers both "what in this tree runs automatically?" (`audit`) and "what did this change add?" (`diff`), because `audit(head)` is implemented as `diff(empty_tree, head)` ([ADR-0004](docs/adr/0004-architecture-and-project-layout.md)).
3. **Deterministic verdicts.** For a given version, report bytes are a pure function of the inputs, identical on Linux, macOS, and Windows ([ADR-0006](docs/adr/0006-determinism-contract-and-testing-strategy.md)).

## Highlights

- **Never executes analyzed code**: static reads of git objects only.
- **Offline by default**: no network access during analysis or in `build.rs`.
- **Deterministic by contract**: ordered maps only, no wall-clock time (both banned in `clippy.toml`), and no floating point in the engine and database.
- **Fail-closed budgets**: nesting depth ≤ 64, symlink hops ≤ 16, bounded tree entries, and object sizes checked from headers before reading. Input over a budget is reported, never dropped silently.
- **`#![forbid(unsafe_code)]`** in every crate.
- **One Rust binary** with few direct dependencies, all audited by `cargo deny`.
- **Open database** with mandatory primary evidence and inert test fixtures.

## Status and roadmap

What exists in this repository today:

| Component | State |
| --- | --- |
| Three-crate workspace with compiler-enforced layering | Done |
| `db/` v1 schema types, strict validation, hidden-character check | Done |
| Canonical JSON database with SHA-256 digest | Done (in memory; release asset planned) |
| Inert fixture format and `db-validate` CI check | Done |
| Database entries | 3 (Phase 1 target: 15–20) |
| Core types: `RepoPath`, `EscapedText`, `Finding`, `Severity`, `SignalId` | Done |
| Metadata-only git tree walk with limits; symlink resolution inside the tree | Done |
| Isolated gix object store; SHA-256 repositories rejected | Done |
| Autorun analyzer, JSONC parser, `text`/`json` output, CLI commands | Planned (Phase 1) |

Roadmap ([ADR-0014](docs/adr/0014-phased-roadmap-and-noise-validation-gates.md)), all planned:

- **v0.1.0**: `audit`, `diff`, `explain`; `text` and `json` output; GitHub Releases.
- **v0.2.0**: `watch`, pre-commit mode, `synvak.toml` read from the base side only, guardrails, `markdown` and `compact` output.
- **v0.3.0**: semantic ignore-file analysis and concealment detection.
- **v0.4.0**: SARIF 2.1.0, a GitHub Action, first batch of offline lockfile checks.
- **v0.5.0**: second lockfile batch, combination rules, agent hook recipes.
- **v1.0.0**: frozen CLI, exit codes, schemas, and signal IDs, after a mandatory release candidate.

Every `0.x.0` tag must pass a noise gate: 100% recall on the incident fixture corpus and at most 2% false positives for `high`/`critical` signals on real pull requests.

## Installation

No release has been published yet. Prebuilt binaries for Linux, macOS, and Windows on GitHub Releases, with `SHA256SUMS`, a CycloneDX SBOM, GitHub Artifact Attestations, and `cargo-binstall` support, are planned for `v0.1.0` ([ADR-0011](docs/adr/0011-release-system-and-strict-semver-policy.md)). Homebrew and winget packages are planned for `v0.2.0`–`v0.3.0`.

To build from source, use the toolchain pinned in `rust-toolchain.toml` (Rust 1.100.0, also the MSRV):

```sh
git clone https://github.com/synvak/synvak.git
cd synvak
cargo build --release --locked -p synvak-cli
```

The binary currently prints only its version; analysis commands are not implemented yet.

## Planned interface

> Decided in ADRs, not implemented yet. Names may still change before `v1.0.0`.

**Commands** ([ADR-0014](docs/adr/0014-phased-roadmap-and-noise-validation-gates.md)): `audit` scans a whole tree, `diff` reports what changed between a base and a head, `explain` describes a signal, and `watch` (v0.2) tracks drift across `git pull`.

**Output formats** ([ADR-0009](docs/adr/0009-output-formats-exit-codes-and-signal-ids.md)):

| Format | Phase | Purpose |
| --- | --- | --- |
| `text` | v0.1 | Default terminal report with a scope header |
| `json` | v0.1 | Versioned canonical JSON for tools and agents |
| `markdown` | v0.2 | Forge-agnostic summaries for pull requests |
| `compact` | v0.2 | One line per finding for editors |
| `sarif` | v0.4 | SARIF 2.1.0 for code-scanning UIs |

Every report will carry a scope header (`mode`, `base_oid`, `head_oid`, `files_scanned`, `files_skipped`, `db_sha256`, `config_source`) and warn when `base_oid == head_oid`.

**Exit codes** (ADR-0009 §4):

| Code | Meaning |
| --- | --- |
| `0` | Success; no finding meets the `--fail-on` threshold (default `none`) |
| `1` | One or more findings meet or exceed `--fail-on` |
| `2` | Usage, configuration, or git range error (for example, a SHA-256 repository) |
| `3` | Fatal environment or I/O error |

Fatal errors (`2`, `3`) always take precedence over `0` and `1`.

**Signal IDs** are permanent and opaque: `SVK1001`–`SVK9999`, never deleted or reused. Thousand-blocks are allocation ranges: `1xxx` autorun, `2xxx` trust, `3xxx` guardrails, `4xxx` ignore files, `5xxx` concealment, `6xxx` combinations, `9xxx` engine and fail-closed. A finding can also name the database entry that triggered it.

## How it works

synvak is three crates. Dependencies point one way only, and the compiler enforces it ([ADR-0004](docs/adr/0004-architecture-and-project-layout.md)).

```mermaid
flowchart LR
    accTitle: synvak crate dependency direction
    accDescr: synvak-cli depends on synvak-core, which depends on synvak-db. Nothing depends upward. synvak-db embeds the db directory at build time.
    cli["synvak-cli<br/>thin CLI, exit codes"] --> core["synvak-core<br/>pure deterministic engine"]
    core --> db["synvak-db<br/>schema, validation, embedded DB"]
    dbdir[("db/ entries<br/>CC0-1.0")] -. "embedded at build time" .-> db
```

`synvak-cli` depends on `synvak-core`, which depends on `synvak-db`. Nothing depends upward. `synvak-db` has no git or CLI dependencies and embeds `db/entries/` at build time.

The analysis pipeline:

```mermaid
flowchart TD
    accTitle: synvak analysis pipeline
    accDescr: audit is diff against an empty tree. Trees are read from git objects through a TreeStore, walked metadata-only into sorted paths, and symlinks are resolved inside the tree. Analyzers, sorted findings, and escaped renderers are planned.
    audit["audit(head) (planned)"] -->|"= diff(empty_tree, head)"| diff["diff(base, head) (planned)"]
    diff --> store["TreeStore<br/>isolated gix store or in-memory store"]
    store --> walk["Metadata-only walk<br/>sorted paths + skipped list<br/>depth, entry and size limits"]
    walk --> sym["Symlink resolution inside the tree<br/>never the host filesystem"]
    sym --> an["Analyzers vs embedded DB (planned)"]
    dbx[("Embedded open DB")] --> an
    an --> f["Findings in a total order (planned)"]
    f --> r["Renderers via EscapedText<br/>text, json (planned)"]
```

Running `audit` means diffing a tree against the empty tree, so both modes share one code path. Git objects are read through a `TreeStore`: a repository opened in gix isolated mode, or an in-memory store in tests. The walk reads only names, modes, and object ids, never file contents, and returns sorted repository paths plus an explicit list of skipped entries. Symlinks are resolved against the tree itself, so a link can never reach the host filesystem. Then, once implemented, analyzers match paths and contents against the embedded database, findings are sorted in a strict total order, and every untrusted string reaches the output through `EscapedText`.

## The open database

An entry is included only if it **executes code or expands trust without an explicit user command**. Entries record verifiable facts with primary evidence, never synvak's severity opinions ([ADR-0005](docs/adr/0005-open-database-format-and-schema.md)).

Each entry is a TOML file under `db/entries/<category>/<id>.toml` with an `id`, `status`, `title`, `description`, file `format`, `execution_context`, `platforms`, `paths`, the `[[tools]]` that act on it (`trigger`, `gate`), `[[match]]` rules, and `[[evidence]]` URLs with the date they were checked. See [`ide.vscode.tasks-folder-open.toml`](db/entries/ide/ide.vscode.tasks-folder-open.toml) for a complete example.

Every entry has inert fixtures in `db/fixtures/<id>/fixture.toml`: at least one case that must match and one that must not. Fixture files exist only as TOML data with harmless payloads (`echo synvak-fixture`), so cloning or opening this repository never triggers autorun.

```mermaid
flowchart LR
    accTitle: synvak open database build and validation
    accDescr: Entry TOML files are embedded by build.rs without parsing or network access, validated at load time, and compiled to canonical JSON with a SHA-256 digest. In CI, db-validate checks that every entry has inert fixtures with matching and non-matching cases.
    e["db/entries/*/*.toml"] --> b["build.rs: embed only<br/>no parsing, no network"]
    b --> v["Load + validate<br/>schema, ADR-0005 rules,<br/>hidden-character check"]
    v --> j["Canonical JSON<br/>+ SHA-256 (db_sha256)"]
    x["db/fixtures/*/fixture.toml<br/>inert virtual files"] --> t["db-validate CI check<br/>≥1 match and ≥1 no_match case"]
    v --> t
    j -. "release asset (planned)" .-> rel["GitHub Release"]
```

`build.rs` only lists and embeds entry files; it parses nothing and makes no network calls. At load time each entry is checked against the v1 schema, the ADR-0005 rules, and a hidden-character check, then compiled to canonical JSON (sorted by `id`) whose SHA-256 identifies the database snapshot in every report. In CI, `db-validate` requires matching and non-matching fixture cases for every entry.

The database is dedicated to the public domain under [CC0-1.0](db/LICENSE).

## Design principles

- **Deterministic by contract** ([ADR-0006](docs/adr/0006-determinism-contract-and-testing-strategy.md)). For a given version, output is a pure function of the base and head trees, the synvak version, the database digest, the base-side configuration, and a reference time: the same bytes regardless of OS, `TZ`, locale, working directory, or thread count. Budgets count work, not time. Host diagnostics go to stderr, never into reports. CI runs a cross-OS determinism job on every pull request.
- **Untrusted input, never executed** ([ADR-0007](docs/adr/0007-self-security-and-supply-chain.md)). synvak reads git objects directly and never runs, checks out, or sources analyzed files. Repositories are opened in gix isolated mode: system, user, and environment configuration (including `GIT_*` variables) is ignored and `include`/`includeIf` are not followed. The repository's own `config` is still read, because gix needs it to learn the repository format and object hash, but synvak only reads objects and never runs hooks, filters, or other commands it configures. Repositories that borrow objects through alternates are refused. Objects are sized from their headers before they are read. Policy will come only from the base side, never from the pull request under review.
- **Safe output** ([ADR-0009](docs/adr/0009-output-formats-exit-codes-and-signal-ids.md)). `EscapedText` already escapes control characters, bidi and invisible code points, and neutralizes GitHub Actions workflow commands. By design, renderers will accept only `EscapedText`, untrusted snippets will be capped at 120 escaped characters in separate `untrusted_*` JSON fields, and stdout will carry only the requested document.
- **Minimal, audited dependencies** (ADR-0007, [`deny.toml`](deny.toml)). `synvak-db` depends on `serde`, `toml`, and `sha2`; `synvak-core` adds `gix`, pinned exactly with default features off. Its `sha256` feature is enabled only so SHA-256 repositories can be rejected with a typed error. `cargo deny` rejects unknown sources, yanked or unmaintained crates, disallowed licenses, and banned crates. `Cargo.lock` is committed and the toolchain is pinned.
- **Small and reviewable** ([ADR-0010](docs/adr/0010-git-github-workflow-and-review-system.md)). Production files are capped at 350 lines, pull requests target about 500 lines, and `main` takes squash merges only.

The [ADR index](docs/adr/README.md) is the source of truth for every decision.

## Security

synvak assumes the audited repository and pull-request `head` are fully attacker-controlled. [SECURITY.md](SECURITY.md) describes the threat model, invariants, and trust boundaries.

Please report vulnerabilities privately through GitHub Security Advisories, not public issues.

## When synvak is not the right tool

- It does not run or sandbox code, and it does not detect malware behavior at runtime.
- It is not an online vulnerability or advisory scanner; it works offline.
- It is not a secrets scanner.
- Local hooks cannot stop a process running with your own permissions. Enforcement needs required CI status checks on protected branches.
- Today it cannot scan anything yet: see [Status and roadmap](#status-and-roadmap).

## Contributing

Contributions are welcome. Start with [CONTRIBUTING.md](CONTRIBUTING.md), then [AGENTS.md](AGENTS.md) for the rules and [docs/adr/](docs/adr/README.md) for the reasoning behind them.

## Name

*synvak* comes from Norse *Syn*, guardian of the hall doors, and *vaka*/*vakt*, "watch" or "guard" ([ADR-0015](docs/adr/0015-project-name-and-trademark-verification.md)).

## License

The code is licensed under either of [MIT](LICENSE-MIT) or [Apache-2.0](LICENSE-APACHE), at your option. The database in [`db/`](db/) is licensed under [CC0-1.0](db/LICENSE) ([ADR-0003](docs/adr/0003-licensing-code-and-database.md)).

Unless you explicitly state otherwise, any contribution outside `db/` intentionally submitted for inclusion in synvak by you, as defined in the Apache-2.0 license, shall be dual licensed as above, without any additional terms or conditions. Contributions to `db/` are dedicated under CC0-1.0.
