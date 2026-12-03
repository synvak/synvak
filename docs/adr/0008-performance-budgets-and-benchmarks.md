# ADR-0008: Performance Budgets, Tiered Limits, and CI Benchmarks

- **Status:** Accepted
- **Date:** 2026-12-04

## Context

`synvak` must feel instantaneous in daily developer workflows (`git pull` via `watch`, pre-commit hooks, AI agent pre-push checks, and PR CI) while staying strictly deterministic (ADR-0006) and resilient against hostile inputs designed to cause OOM, CPU exhaustion, or budget-starvation evasion.

## Decision

### 1. Performance Budgets
- **`synvak diff` (typical PR: ≤ 50 files, ≤ 5 MB):** target **< 200 ms**, hard ceiling **< 1 s**.
- **`synvak watch` (post-pull hook):** **< 150 ms** by running Tier 1 surfaces by default (`db/` autorun configs, symlinks, `synvak.toml`; optional `--full`).
- **`synvak audit` (large repo: 100k files):** **< 10 s** with peak RSS **≤ 256 MB**.
- **Release binary size (strip + LTO):** **< 15 MB** for core v0.1–v0.3; **< 25 MB** once optional `tree-sitter` grammars (gated behind Cargo feature `ast`) are added.

### 2. Deterministic Resource Limits & Anti-Starvation Design
1. **Two-tier global execution budget (anti-padding attack):**
   - **Tier 1 (reserved priority budget, allocated first sorted by `RepoPath`):** `db/` catalog surfaces, `synvak.toml`, ignore files (`.gitignore`/`.dockerignore`/`.npmignore`), `CODEOWNERS`, lockfiles, and X25 referenced scripts.
   - **Tier 2 (remaining budget, sorted by `RepoPath`):** all other source/text/binary files.
   - Prevents alphabetical padding attacks (e.g., `!.pad_*` files exhausting the global budget before `.vscode/tasks.json`).
2. **Per-class file size limits (fail-closed `UNANALYZED` if exceeded):**
   - Execution configs, ignore files, `synvak.toml`: **≤ 1 MB**.
   - General source files and scripts: **≤ 5 MB**.
   - Lockfiles (streaming parser): **≤ 50 MB**.
   - Binaries: bounded header/window reads only (first 8000 bytes + bounded magic scan), never loaded whole into RAM.
3. **Git blob-bomb protection:** Inspect uncompressed git object header size (`obj.size` / `cat-file --batch-check`) *before* decompressing; oversized blobs only stream the first 8000 bytes and emit `UNANALYZED`.
4. **Correctness-preserving fast tree scan in `diff`:** Do not blindly skip unchanged subtrees (which breaks X6 directory symlinks, X25 indirection from unchanged configs to changed scripts, and D1 ignore impact). Instead perform a lightweight **metadata-only tree walk** (names + modes, zero blob reads) to index symlinks and catalog paths, and only read blobs for changed files, exec-configs with potential X25 references, and ignore files when modified.
5. **Linear complexity guarantees (anti-$O(N \times M)$ / anti-exponential):**
   - Compile all `db/` globs once at startup into a single linear multi-pattern automaton.
   - Iterative X25 reference traversal with `visited` `BTreeSet` and deterministic caps (`MAX_REF_NODES = 1024`, `MAX_REF_DEPTH = 16`).
   - Deterministic ignore-rule cap per ignore file (`MAX_IGNORE_RULES = 10_000`, fail-closed).

### 3. CI Benchmarks (Jitter-Resistant)
- `criterion` microbenchmarks for parsers/matchers + end-to-end benchmark on a deterministic synthetic repo (10k / 100k files).
- Track **jitter-free deterministic metrics** alongside wall-clock time: release binary size and allocation/peak-memory counters.
- Because shared CI runners exhibit 20–40% CPU jitter, PR runs publish deltas in the GitHub job summary and fail only on hard ceiling violations or major regressions (> 30–50%).

## Alternatives Considered

- **Single flat 10 MB file size limit:** Breaks legitimate 15–40 MB monorepo lockfiles while being unnecessarily permissive for tiny JSON/TOML exec-configs.
- **Blindly skipping unchanged git subtrees in `diff`:** Fast, but silently misses X6 directory-symlink remapping and X25 edits to scripts referenced by unchanged configs.
- **Strict 5% wall-clock CI gate on shared runners:** Causes flaky CI failures due to shared runner CPU noise.

## Consequences

- **Positive:** Fast enough for every `git pull` and PR; immune to zlib blob bombs, alphabetical budget starvation, and quadratic blowups while preserving 100% determinism and X6/X25/D1 accuracy.
- **Negative:** Metadata-only tree index adds ~20–50 ms on 100k-file repos (well within the 200 ms / 1 s budgets).
