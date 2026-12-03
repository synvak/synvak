# ADR-0012: Exhaustive `.gitignore` and `.dockerignore` Policy

- **Status:** Accepted
- **Date:** 2026-12-04

## Context

`synvak` is developed with AI coding agents alongside local scratch/working directories, handles security-sensitive material, and itself analyzes `.gitignore`/`.dockerignore` semantics. Our own ignore rules must prevent accidental leaks of conversation/agent files, secrets, local Rust/Cargo tokens, core dumps, and build artifacts across Linux, macOS, and Windows — and must be backed by CI enforcement since `.gitignore` alone does not stop `git add -f`.

## Decision

1. **Canonical `.gitignore` (7 thematic blocks, committed at repository initialization):**
   - **Block 1 — Local working/scratch material:** Local scratch, notes, reports, and agent memory directories excluded in `.gitignore` (never committed).
   - **Block 2 — AI agent configs, local memories, prompts, and transcripts:** Only root `/AGENTS.md` is tracked publicly; ignore `AGENTS.local.md`, `.claude/`, `CLAUDE*.md`, `.gemini/`, `GEMINI*.md`, `.cursor/`, `.cursorrules`, `.cursorignore`, `.codex/`, `.windsurf/`, `.windsurfrules`, `.copilot/`, `.aider*`, `.continue/`, `.roo/`, `.cline/`, `.clinerules`, `.kiro/`, `.trae/`, `.orca/`, `.opencode/`, `.agents/`, `.antigravity/`, `.antigravity-ide/`, `.junie/`, `.factory/`, `.pi/`, `.hermes/`, `.omp/`, `.openclaude/`, `.qwen/`, `.kimi-code/`, `.augment/`, `.amazonq/`, `.mcp.json`, `mcp.json`, `*.prompt.md`, `*.conversation.md`, `*.transcript.jsonl`, `*.local.{toml,json,yaml,yml}`.
   - **Block 3 — Secrets, keys, tokens, local autorun configs, and dumps:** `.env`, `.ENV`, `.env.*`, `.envrc`, `.direnv/`, `.cargo/credentials*`, `.cargo/config.toml`, `.cargo/config`, `*.pem`, `*.PEM`, `*.key`, `*.KEY`, `*.p8`, `*.p12`, `*.pfx`, `*.jks`, `*.keystore`, `*.jwk`, `*.jwks`, `*.gpg`, `*.asc`, `*.minisign`, `*.sec`, `*.age`, `*.kdb`, `*.kdbx`, `*.ovpn`, `cosign.key`, `*.cosign.key`, `id_rsa*`, `id_ed25519*`, `id_ecdsa*`, `credentials.json`, `*service-account*.json`, `*service_account*.json`, `application_default_credentials.json`, `secrets.*`, `*.secret`, `*.secrets`, `.secrets/`, `*.token`, `.token*`, `.netrc`, `.npmrc`, `.pypirc`, `.git-credentials`, `.aws/`, `.gcp/`, `.azure/`, `.docker/config.json`, `kubeconfig`, `*.kubeconfig`, `*.tfstate`, `*.tfstate.*`, `*.tfvars`, `.terraform/`, `*.har`, `*.sqlite`, `*.sqlite3`, `*.db-shm`, `*.db-wal`, `core`, `core.*`, `*.core`, `*.dmp`, `*.mdmp`.
   - **Block 4 — Rust/Cargo, fuzzing, coverage, and formal verification (`Cargo.lock` remains tracked):** `/target/`, `**/*.rs.bk`, `*.pdb`, `/fuzz/corpus/`, `/fuzz/artifacts/`, `/fuzz/target/`, `*.profraw`, `*.profdata`, `/coverage/`, `/lcov.info`, `.kani/`, `flamegraph.svg`, `perf.data*`.
   - **Block 5 — Local `synvak` outputs and temp files:** `.synvak-cache/`, `/synvak-db.json`, `*.synvak.json`, `*.sarif` (with `!tests/golden/**/*.sarif`), `*.orig`, `*.rej`, `*.bak`, `*.tmp`, `*.temp`, `*.log`.
   - **Block 6 — OS artifacts (macOS, Windows, Linux):** `.DS_Store`, `.AppleDouble`, `.LSOverride`, `._*`, `.Spotlight-V100`, `.Trashes`, `Thumbs.db`, `Thumbs.db:encryptable`, `ehthumbs.db`, `Desktop.ini`, `$RECYCLE.BIN/`, `*.lnk`, `*~`, `.fuse_hidden*`, `.directory`, `.Trash-*`, `.nfs*`.
   - **Block 7 — Editors & IDEs:** `.vscode/`, `*.code-workspace`, `.idea/`, `*.iml`, `.zed/`, `.fleet/`, `*.swp`, `*.swo`, `*.swn`, `.vim/`, `tags`, `TAGS`.

2. **Canonical `.dockerignore` (if Docker is used: default-deny + allowlist + final re-exclusion):**
   - Start with `*` (blocks `.git/`, private folders, `db/fixtures/`, and any newly created local file by default).
   - Explicitly allowlist only compile inputs: `!Cargo.toml`, `!Cargo.lock`, `!rust-toolchain.toml`, `!LICENSE-MIT`, `!LICENSE-APACHE`, `!crates/`, `!crates/**`, `!db/`, `!db/LICENSE`, `!db/schema/`, `!db/schema/**`, `!db/entries/`, `!db/entries/**`.
   - End with a **mandatory final re-exclusion block** (Docker *"last match wins"* rule) blocking `**/target/`, `**/fuzz/`, `**/*.rs.bk`, `**/*.pdb`, `**/.env*`, `**/.envrc`, `**/*.{pem,key,p8,p12,minisign,sec,age,har,core,dmp,log,bak,swp}`, `**/.DS_Store`, `**/Thumbs.db`, `**/.claude/`, `**/.gemini/`, `**/CLAUDE*.md`, `**/GEMINI*.md`, `**/AGENTS.local.md`, and `**/*.local.*` even if accidentally placed inside `crates/` or `db/`.
   - Avoid hardcoded `[[bench]]` / `[[test]]` manifest declarations that break when test/bench files are omitted from the Docker context.

3. **CI defense-in-depth (`no-private-files`, beats `git add -f` and Linux case sensitivity):**
   - Required CI check inspects `git ls-files` case-insensitively and fails if any tracked path matches private working dirs, AI agent artifacts, `.env*`, `.cargo/credentials*`, or contains `-----BEGIN .* PRIVATE KEY-----` headers.

## Alternatives Considered

- **Denylist-only `.dockerignore`:** Rejected because any new local file or folder silently leaks into the Docker build context.
- **Relying solely on `.gitignore` without CI enforcement:** Rejected because `git add -f` and case variations on Linux (e.g., `.ENV`) bypass `.gitignore`.

## Consequences

- **Positive:** Eliminates leaks of private notes, AI conversations, Cargo/cloud tokens, and core dumps across git and Docker; serves as a live best-practice example of `synvak`'s own domain.
- **Negative:** Adding a new root directory needed by Docker builds requires explicitly adding it to `.dockerignore`'s allowlist (intentional friction).
