# AGENTS.md — Contributor & AI Agent Guide

Operational rules for `synvak`. Rationale lives in [`docs/adr/`](docs/adr/README.md).

## Architecture Map

```text
db/                 # Open database (CC0-1.0): schema/, entries/, fixtures/
docs/adr/           # Architectural Decision Records (English, source of truth)
crates/
  synvak-db/        # Embedded DB loader, schema types, lookup (zero git/CLI deps)
  synvak-core/      # Pure deterministic engine: model/, git/, parsers/, analyzers/, output/
  synvak-cli/       # Thin CLI: commands, exit codes
```

- Compiler-enforced dependency direction: `synvak-cli -> synvak-core -> synvak-db` (ADR-0004).
- Unified pipeline: `audit(head)` is implemented as `diff(empty_tree, head)`.
- Public repository language: **English** for all code, comments, docs, commits, and `db/` (ADR-0001).

## Non-Negotiable Invariants

1. **Bit-for-bit determinism (ADR-0006):**
   - `#![forbid(unsafe_code)]` across all crates.
   - Use `BTreeMap`/`BTreeSet` only; `clippy.toml` forbids `HashMap`, `HashSet`, `SystemTime`, and `Instant`.
   - Zero `f32`/`f64` in `synvak-core` and `synvak-db`. Use fixed-width integers (`u32`, `u64`) and `to_le_bytes()`.
   - Identical output bytes across Linux, macOS, and Windows regardless of `TZ`, `LC_ALL`, `cwd`, or thread count.
2. **Shield types & structured errors (ADR-0006, ADR-0009):**
   - Use `RepoPath` (raw POSIX-separated relative bytes), `BaseConfig` vs `HeadConfig`, and `EscapedText` in renderers.
   - Never use host `PathBuf` as map keys, lossy `String` paths, or raw `err.to_string()` inside findings.
3. **File & PR size limits (ADR-0004, ADR-0010):**
   - Production Rust files (`crates/*/src/**/*.rs`): **250 lines soft target**, **350 lines hard max**.
   - Keep PRs **<= ~500 lines** (excluding `Cargo.lock` and fixtures/golden files). No drive-by refactors of unrelated files.
4. **Dependencies (ADR-0007):**
   - Zero new crates in `Cargo.toml` without explicit maintainer approval and a green `cargo deny check`.
   - `serde_yaml` is banned. `build.rs` may never access the network or paths outside the repo.
5. **Inert fixtures only (ADR-0005, ADR-0007):**
   - All `db/fixtures/` entries use virtual-tree `fixture.toml` definitions with harmless payloads (`echo synvak-fixture`).
   - Never execute analyzed code or commit live autorun configs in `tests/` or `db/fixtures/`.
6. **No guessing (ADR-0013):**
   - Never invent APIs, tool behaviors, format specs, or primary evidence URLs. Verify against docs/code or state uncertainty.
7. **No test or policy weakening (ADR-0006, ADR-0013):**
   - Never weaken tests, golden files, `clippy.toml`, `deny.toml`, or CI workflows to make checks pass.
   - Never add `#[ignore]` without a linked tracking issue.
8. **Git & hygiene (ADR-0010, ADR-0012):**
   - Trunk-based on `main`, squash-and-merge only, Conventional Commits (`feat`, `fix`, `db`, `docs`, `ci`, `chore`, `refactor`, `test`).
   - **Zero AI attribution** (`Co-Authored-By` or AI tool trailers) in commits or PR metadata.
   - Never run `--no-verify`, `push --force`, `reset --hard`, or create/move `v*` tags.
   - Never commit secrets, `.env*`, `.cargo/credentials*`, or local scratch/agent files.

## Rust Style & Module Conventions

- **Modules:** Rust 2018+ layout (`foo.rs` + `foo/`), never `mod.rs`.
- **Tests:** unit tests in `#[cfg(test)] mod tests` at the bottom of each file; integration tests in `tests/`.
- **Constructors & errors:** validate domain types with `::new(...) -> Result<Self, ...>`; no ad-hoc string errors.
- **Visibility & docs:** keep internals private; add concise `///` docstrings on all `pub` items, `# Errors` on `Result` functions, and `# Examples` doctests using `?` (never `.unwrap()`).
- **Comments (why, not what):** explain intent, invariants, tradeoffs, or subtle bugs prevented—never narrate obvious syntax.
- **Formatting & imports:** `cargo fmt` is canonical; group imports (`std`, external crates, `crate::`).

## Pre-PR Verification Commands

Run all checks locally before opening or updating a PR:

```sh
cargo fmt --all -- --check
cargo clippy --all-targets -- -D warnings
cargo test --workspace --locked
cargo deny --all-features check
bash scripts/check-file-lines.sh
```
