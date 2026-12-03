# ADR-0002: Implementation Language — Rust

- **Status:** Accepted
- **Date:** 2026-12-03

## Context

`synvak` requires a single, fast, offline, cross-platform static binary that safely processes untrusted repository inputs (arbitrary non-UTF-8 paths, hostile YAML/JSON/TOML, large diffs, binary files) with strict determinism, low memory overhead, and long-term maintainability (5–15 years). Future phases will also require `tree-sitter` for AST-level checks (e.g., C3) and native git object reading with SHA-256 fallback.

## Decision

1. **Core engine language:** Use **Rust** (Edition 2024).
2. **MSRV policy:** Pin an explicit `rust-version` (MSRV) in `Cargo.toml` at v0.1 initialization, verify it in CI, and only bump it in minor or major releases (never in patch releases).
3. **Git reading strategy:** Use `gitoxide` (`gix`) for local object/tree reading with a documented fallback to the `git` CLI binary for edge cases such as SHA-256 repositories until `gix` SHA-256 support is complete.
4. **Ignore matchers:** Implement `.dockerignore` and `.npmignore`/`files` matchers in Rust validated by differential tests against `git check-ignore`, `moby/patternmatcher`, and `npm pack --dry-run`.

## Alternatives Considered

- **Go:** Faster compilation, gentler contributor onboarding, and native access to `moby/patternmatcher` and `git-pkgs/gitignore`. Rejected primarily because official `tree-sitter` bindings (`go-tree-sitter`) require `cgo` (breaking clean cross-platform static builds), and the pure-Go alternative (`gotreesitter`) is still pre-1.0 (`v1.0.0-rc.2`, single primary maintainer).
- **Python / TypeScript:** Rejected due to runtime dependencies, performance goals (< 1 s typical PR diff), and distribution friction (shipping npm/PyPI wrappers would contradict the tool's own security posture).

## Consequences

- **Positive:** Single static binary with zero runtime dependencies; guaranteed linear-time regex (`regex` crate, ReDoS-resistant); safe byte-oriented path handling (`bstr`); strong type system enforcing fail-closed parsing and deterministic ordered maps (`BTreeMap`); native `tree-sitter` without CGo friction; mature supply-chain auditing (`cargo-deny`, `cargo-audit`).
- **Negative:** Slower compile times and steeper learning curve for occasional contributors; `.dockerignore` and `.npmignore` matchers must be implemented and differentially tested in-house.
