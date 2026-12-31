# ADR-0008: Performance Budgets, Tiered Limits, and CI Benchmarks

- **Status:** Accepted (Amended 2026-12-31)
- **Date:** 2026-12-04

## Context

`synvak` must feel instantaneous in daily developer workflows (checks around `git pull`, pre-commit hooks, AI agent pre-push checks, and PR CI) while staying strictly deterministic (ADR-0006) and resilient against hostile inputs designed to cause OOM, CPU exhaustion, or budget-starvation evasion.

## Decision

### 1. Performance Budgets
- **`synvak diff` (typical PR: ≤ 50 files, ≤ 5 MB):** target **< 200 ms**, hard ceiling **< 1 s**.
- **`synvak diff` (large repo: 100k files, 2026-12-22 amendment):** **< 2 s** with peak RSS **≤ 384 MB**. The cost follows the size of the repository, not of the PR, because both trees are walked (§2.4).
- **`synvak diff` in a local Git hook (repo of up to 10k files, 2026-12-22 amendment):** **< 150 ms**. It replaces the budget of `watch`, which is now a recipe (ADR-0014).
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
3. **Git blob-bomb protection:** Inspect uncompressed git object header size (`gix` object header size) *before* decompressing; oversized blobs only stream the first 8000 bytes and emit `UNANALYZED`.
4. **Correctness-preserving fast tree scan in `diff`:** Do not blindly skip unchanged subtrees (which breaks X6 directory symlinks, X25 indirection from unchanged configs to changed scripts, and D1 ignore impact). Instead perform a lightweight **metadata-only tree walk** (names + modes, zero blob reads) to index symlinks and catalog paths, and only read blobs for changed files, exec-configs with potential X25 references, and ignore files when modified.
5. **Linear complexity guarantees (anti-$O(N \times M)$ / anti-exponential):**
   - Compile all `db/` globs once at startup. **(2026-12-22 amendment):** the compiled form is a lookup by the last path segment, not a multi-pattern automaton (done in roadmap step 0.2-A1). Almost every glob ends in a literal name, so one lookup per path is enough; globs whose last segment contains `*` stay in a short list that is always tried.
   - Iterative X25 reference traversal with `visited` `BTreeSet` and deterministic caps (`MAX_REF_NODES = 1024`, `MAX_REF_DEPTH = 16`).
   - Deterministic ignore-rule cap per ignore file (`MAX_IGNORE_RULES = 10_000`, fail-closed). This is about `.gitignore`-style files; the `[[ignore]]` list of `synvak.toml` has its own cap of 256.
   - **Worst case (2026-12-22 amendment):** a limit is valid only if the most expensive input it still accepts stays affordable. ADR-0018 §3 says how to test it.
6. **Directory-symlink projection budgets (2026-12-31 amendment):** Each projected virtual path must stay `<= MAX_PATH_BYTES` (4,096 bytes), and cumulative projected virtual-path bytes per tree are capped at `MAX_PROJECTED_SYMLINK_BYTES = 32 MiB` alongside `MAX_PROJECTED_SYMLINK_PATHS = 50,000`. Exceeding any cap fails closed with `SVK9002` on the root link. An over-long path is skipped and the link's other paths are still projected; the path-count and byte caps stop that link's projection. The 32 MiB cap is at most 1/8 of the 256 MB `audit` budget and 1/12 of the 384 MB `diff` budget, leaving room for the walk, index, and report.

### 3. CI Benchmarks (Jitter-Resistant)
- `criterion` microbenchmarks for parsers/matchers + end-to-end benchmark on a deterministic synthetic repo (10k / 100k files).
- Track **jitter-free deterministic metrics** alongside wall-clock time: release binary size and allocation/peak-memory counters.
- Because shared CI runners exhibit 20–40% CPU jitter, PR runs publish deltas in the GitHub job summary and fail only on hard ceiling violations or major regressions (> 30–50%).
- **(2026-12-22 amendment):** `scripts/make-synthetic-repo.py` builds the synthetic repositories. Next comes a weekly job that measures and blocks nothing (roadmap step 0.3-A3). The gate on PRs waits until those numbers are stable, and `criterion` is added only if a maintainer approves it (ADR-0007).

## Alternatives Considered

- **Single flat 10 MB file size limit:** Breaks legitimate 15–40 MB monorepo lockfiles while being unnecessarily permissive for tiny JSON/TOML exec-configs.
- **Blindly skipping unchanged git subtrees in `diff`:** Fast, but silently misses X6 directory-symlink remapping and X25 edits to scripts referenced by unchanged configs.
- **Strict 5% wall-clock CI gate on shared runners:** Causes flaky CI failures due to shared runner CPU noise.

## Consequences

- **Positive:** Fast enough for every `git pull` and PR; immune to zlib blob bombs, alphabetical budget starvation, and quadratic blowups while preserving 100% determinism and X6/X25/D1 accuracy.
- **Negative:** Metadata-only tree index adds ~20–50 ms on 100k-file repos (well within the 200 ms / 1 s budgets).
