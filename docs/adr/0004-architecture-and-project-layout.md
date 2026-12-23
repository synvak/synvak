# ADR-0004: Architecture, Workspace Layout, and File Size Limits

- **Status:** Accepted (Amended 2026-12-08, 2026-12-22)
- **Date:** 2026-12-03

## Context

`synvak` must remain clean, fast to compile, easy for AI agents and humans to navigate, cross-platform (Linux, macOS, Windows), and strictly deterministic over a 5–15 year horizon. A single-crate layout risks accidental cross-layer coupling (especially when AI agents edit code) and slower incremental builds as signal families grow, while an over-fragmented multi-crate hexagonal layout creates unnecessary boilerplate.

## Decision

1. **Minimal 3-crate Cargo workspace + root `db/`:**
   ```text
   db/                        # Open database (CC0-1.0): schema/, entries/, fixtures/
   docs/adr/                  # Architectural Decision Records (English)
   crates/
     synvak-db/               # Embedded DB loader, schema types, lookup (zero git/CLI deps)
     synvak-core/             # Pure deterministic engine: model/, git/, config/, analyzers/<family>/, output/
     synvak-cli/              # Thin CLI (clap): audit, diff, watch, explain, exit codes
   ```
   - Dependency direction is enforced by the Rust compiler: `synvak-cli -> synvak-core -> synvak-db`.
   - **Packaging (2026-12-08 amendment):** The open database lives at `crates/synvak-db/db/` instead of the repository root, because a published `.crate` can only embed files inside its own package directory. The CLI package is published as `synvak` (directory `crates/synvak-cli/`, library target `synvak_cli`) so `cargo install synvak` works.
   - **As built (2026-12-22 amendment):** the CLI parses its arguments by hand, without `clap`, to keep the dependency tree small (ADR-0007). Analyzers are plain functions run in one fixed order from `engine/run.rs`, not implementations of an `Analyzer` trait. The top-level modules of `synvak-core` are `git/`, `parsers/`, `analyzers/`, `config/`, `engine/`, and `output/`. `watch` is a documented recipe, not a command (ADR-0014).
   - Future adapters (e.g., an optional `synvak-mcp` crate) become sibling crates calling `synvak-core` without touching the core engine.
2. **Core design patterns (minimal, only where justified):**
   - **Pure deterministic pipeline:** `TreeDiff -> Analyzers -> Sorted Report`. `audit` is implemented as `diff(empty_tree, head)` so both modes share a single code path.
   - **Simple `Analyzer` trait:** One method (`&AnalysisContext -> Vec<Finding>`) allowing each signal family (`autorun/`, `trust/`, `guardrails/`, `ignore/`, `concealment/`, `combos/`) to scale independently without a plugin system or DI framework.
   - **Cross-platform by construction:** File modes (`+x`, symlinks, gitlinks) are read from git tree objects rather than the host filesystem; path matching handles Windows/macOS case-folding, NTFS edge cases, and CRLF.
3. **File size limits (enforced in CI for `crates/**/src/**/*.rs`):**
   - **Soft target:** 250 lines per file.
   - **Hard maximum:** 350 lines per file (excluding generated data and test fixtures).
   - One clear responsibility per file (e.g., one signal or one format parser per file).

## Alternatives Considered

- **Single Cargo crate (`src/`):** Simpler initially, but the compiler cannot prevent cross-layer imports between CLI, git, and pure analyzers, and incremental rebuilds slow down as parsers and `tree-sitter` are added.
- **Heavy hexagonal/multi-crate architecture (10+ crates):** Excessive indirection and boilerplate; violates minimal overengineering.
- **Stricter line limit (100–150 lines):** Causes artificial file fragmentation and import boilerplate in Rust.

## Consequences

- **Positive:** Compiler-enforced architectural boundaries prevent spaghetti code as agents and contributors add features; faster incremental compilation; `synvak-db` and `synvak-core` are naturally reusable; files fit cleanly in a single agent read/edit and support PRs ≤ 500 lines.
- **Negative:** Slight upfront workspace setup (three `Cargo.toml` files + root workspace manifest) compared to a single crate.
