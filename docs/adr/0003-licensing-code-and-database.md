# ADR-0003: Licensing — Code and Open Database

- **Status:** Accepted
- **Date:** 2026-12-03

## Context

`synvak` consists of two distinct assets with different adoption goals:
1. The **CLI and deterministic Rust engine**, which will be run by developers, CI pipelines, and AI agents (e.g., pre-push self-checks via CLI, hooks, skills, or optional MCP) across Linux, macOS, and Windows, and may later expose reusable Rust crates.
2. The **open database of auto-executing repository files** (`db/`), whose strategic value depends on frictionless adoption by editors, AI agent harnesses, security teams, and even competing scanners.

## Decision

1. **Source code (`src/`, build scripts, tooling, documentation):** Dual-licensed under **`MIT OR Apache-2.0`** (standard Rust ecosystem convention, with root `LICENSE-MIT` and `LICENSE-APACHE` files).
2. **Open database (`db/` — catalog entries, schema, and fixtures):** Dedicated to the public domain under **`CC0-1.0`** (with an explicit `db/LICENSE` file).

## Alternatives Considered

- **Apache-2.0 only for code:** Simpler single file, but slightly less idiomatic for Rust libraries and incompatible with GPLv2-only consumers if the core is later published as a crate.
- **GPL-3.0 / AGPL-3.0 for code:** Prevents proprietary forks, but creates adoption friction in corporate CI environments and competing OSS tools.
- **CC-BY-4.0 or MIT for the database:** Preserves mandatory attribution, but adds legal review friction when other tools, editors, or agent harnesses embed the dataset in compiled binaries or prompts.

## Consequences

- **Positive:** Maximum legal compatibility across the Rust and open-source ecosystems; zero friction for other scanners, IDEs, and agents to embed `synvak`'s database; clean distribution via Homebrew, winget, cargo-binstall, and GitHub Releases.
- **Negative:** No legal requirement for downstream consumers of the database to credit `synvak` (impact relies on community recognition and maintaining the highest-quality, evidence-backed catalog).
