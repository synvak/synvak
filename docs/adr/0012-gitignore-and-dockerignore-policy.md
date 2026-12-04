# ADR-0012: Exhaustive `.gitignore` and `.dockerignore` Policy

- **Status:** Accepted
- **Date:** 2026-12-04

## Context

`synvak` is developed with AI coding agents alongside local scratch/working directories, handles security-sensitive material, and itself analyzes `.gitignore`/`.dockerignore` semantics. Our own ignore rules must prevent accidental leaks of conversation/agent files, secrets, local Rust/Cargo tokens, core dumps, and build artifacts across Linux, macOS, and Windows — and must be backed by CI enforcement since `.gitignore` alone does not stop `git add -f`.

## Decision

1. **Canonical `.gitignore` (7 thematic blocks, committed at repository initialization):**
   - **Block 1 — Local working/scratch material:** Local scratch, notes, reports, and agent memory directories excluded in `.gitignore` (never committed).
   - **Block 2 — AI agent configs, local memories, prompts, and transcripts:** Only root `/AGENTS.md` is tracked publicly; ignore `AGENTS.local.md`, `.claude/`, `CLAUDE*.md`, `.gemini/`, `GEMINI*.md`, `.cursor/`, `.cursorrules`, `.cursorignore`, `.codex/`, `.windsurf/`, `.windsurfrules`, `.copilot/`, `.aider*`, `.continue/`, `.roo/`, `.cline/`, `.clinerules`, `.kiro/`, `.trae/`, `.orca/`, `.opencode/`, `.agents/`, `.antigravity/`, `.antigravity-ide/`, `.junie/`, `.factory/`, `.pi/`, `.hermes/`, `.omp/`, `.openclaude/`, `.qwen/`, `.kimi-code/`, `.augment/`, `.amazonq/`, `.mcp.json`, `mcp.json`, `*.prompt.md`, `*.conversation.md`, `*.transcript.jsonl`, `*.local.toml`, `*.local.json`, `*.local.yaml`, `*.local.yml`.
   - **Block 3 — Secrets, keys, tokens, local autorun configs, and dumps:** `.env`, `.ENV`, `.env.*`, `.envrc`, `.direnv/`, `.cargo/credentials*`, `.cargo/config.toml`, `.cargo/config`, `*.pem`, `*.PEM`, `*.key`, `*.KEY`, `*.p8`, `*.p12`, `*.pfx`, `*.jks`, `*.keystore`, `*.jwk`, `*.jwks`, `*.gpg`, `*.asc`, `*.minisign`, `*.sec`, `*.age`, `*.kdb`, `*.kdbx`, `*.ovpn`, `cosign.key`, `*.cosign.key`, `id_rsa*`, `id_ed25519*`, `id_ecdsa*`, `credentials.json`, `*service-account*.json`, `*service_account*.json`, `application_default_credentials.json`, `secrets.*`, `*.secret`, `*.secrets`, `.secrets/`, `*.token`, `.token*`, `.netrc`, `.npmrc`, `.pypirc`, `.git-credentials`, `.aws/`, `.gcp/`, `.azure/`, `.docker/config.json`, `kubeconfig`, `*.kubeconfig`, `*.tfstate`, `*.tfstate.*`, `*.tfvars`, `.terraform/`, `*.har`, `*.sqlite`, `*.sqlite3`, `*.db-shm`, `*.db-wal`, `/core`, `/core.[0-9]*`, `*.core` (root-anchored so modules such as `core.rs` or `core/` are never ignored), `*.dmp`, `*.mdmp`.
   - **Block 4 — Rust/Cargo, fuzzing, coverage, and formal verification (`Cargo.lock` remains tracked):** `/target/`, `**/*.rs.bk`, `*.pdb`, `/fuzz/corpus/`, `/fuzz/artifacts/`, `/fuzz/target/`, `*.profraw`, `*.profdata`, `/coverage/`, `/lcov.info`, `.kani/`, `flamegraph.svg`, `perf.data*`.
   - **Block 5 — Local `synvak` outputs and temp files:** `.synvak-cache/`, `/synvak-db.json`, `*.synvak.json`, `*.sarif` (with `!tests/golden/**/*.sarif`), `*.orig`, `*.rej`, `*.bak`, `*.tmp`, `*.temp`, `*.log`.
   - **Block 6 — OS artifacts (macOS, Windows, Linux):** `.DS_Store`, `.AppleDouble`, `.LSOverride`, `._*`, `.Spotlight-V100`, `.Trashes`, `Thumbs.db`, `Thumbs.db:encryptable`, `ehthumbs.db`, `Desktop.ini`, `$RECYCLE.BIN/`, `*.lnk`, `*~`, `.fuse_hidden*`, `.directory`, `.Trash-*`, `.nfs*`.
   - **Block 7 — Editors & IDEs:** `.vscode/`, `*.code-workspace`, `.idea/`, `*.iml`, `.zed/`, `.fleet/`, `*.swp`, `*.swo`, `*.swn`, `.vim/`, `tags`, `TAGS`.

2. **`.dockerignore` (deferred until Docker is actually used):** No Docker image is planned through `v1.0.0`. If one is introduced, `.dockerignore` must be *default-deny* (`*`) with an explicit allowlist of compile inputs and a final re-exclusion block for secrets/agent files (Docker *"last match wins"*), defined in that PR.

3. **CI defense-in-depth (`no-private-files`, beats `git add -f` and Linux case sensitivity):**
   - Required CI check inspects `git ls-files` case-insensitively and fails if any tracked path matches private working dirs, AI agent artifacts, `.env*`, `.cargo/credentials*`, or contains `-----BEGIN .* PRIVATE KEY-----` headers.

## Alternatives Considered

- **Denylist-only `.dockerignore`:** Rejected because any new local file or folder silently leaks into the Docker build context.
- **Relying solely on `.gitignore` without CI enforcement:** Rejected because `git add -f` and case variations on Linux (e.g., `.ENV`) bypass `.gitignore`.

## Consequences

- **Positive:** Eliminates leaks of private notes, AI conversations, Cargo/cloud tokens, and core dumps across git and Docker; serves as a live best-practice example of `synvak`'s own domain.
- **Negative:** Once Docker is introduced, adding a new root directory needed by builds requires explicitly allowlisting it in `.dockerignore` (intentional friction).
