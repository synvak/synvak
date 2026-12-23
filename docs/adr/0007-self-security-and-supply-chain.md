# ADR-0007: Self-Security, Threat Model, and Supply Chain Policy

- **Status:** Accepted (Amended 2026-12-07, 2026-12-22)
- **Date:** 2026-12-04

## Context

Because `synvak` inspects untrusted repositories and PRs (potentially crafted by nation-state actors or compromised/misbehaving AI agents), the tool itself is a high-value attack surface. It must defend against hostile inputs, hostile output injection, local agent spoofing/tampering, git-config RCE vectors (e.g., CVE-2026-45033, CVE-2026-19592), and supply-chain compromise of its own dependencies and releases.

## Decision

### 1. Threat Model & Core Invariants (`SECURITY.md`)
- Assume the audited repository and PR `head` tree are 100% attacker-controlled (filenames, symlinks, encodings, YAML/JSON bombs, binaries, `.git/config`, commit timestamps).
- **Hard invariants:**
  1. Never execute analyzed code.
  2. Offline by default (no ambient network calls).
  3. Read git objects directly — never follow filesystem symlinks outside the git tree.
  4. Apply config/suppressions exclusively from `BaseConfig` (never from PR `head`, never from the target repo during `audit`).
  5. **Hardened git access:** Open repositories in `gix` with `Options::isolated()` plus explicit API overrides disabling `refs/replace/` (`core.useReplaceRefs=false`) and capping object/delta allocations (`gitoxide.objects.allocLimit`, `gitoxide.objects.cacheLimit`) even under `Trust::Full`. `gix` reads local `.git/config` only for repository format metadata and never executes hooks, `fsmonitor`, filters, or `sshCommand`. If a `git` CLI fallback is ever introduced (deferred, ADR-0002), this is the project's **single canonical invocation**: read-only plumbing only (`rev-parse`, `ls-tree -z`, `cat-file --batch`) with `GIT_CONFIG_NOSYSTEM=1`, `GIT_CONFIG_GLOBAL=/dev/null|NUL`, `GIT_TERMINAL_PROMPT=0`, `LC_ALL=C`, `-c core.fsmonitor=false -c core.hooksPath=/dev/null -c core.pager=cat -c diff.external= -c core.attributesFile=/dev/null -c protocol.ext.allow=never -c diff.renames=false -c core.quotepath=false -c core.autocrlf=false`. Any optional host-environment diagnostic warning about suspicious `.git/config` keys (`fsmonitor`, `hooksPath`, `sshCommand`) must be written to `stderr` only — never emitted as a finding or into `warnings[]`, because `.git/config` is not an input of the determinism contract (ADR-0006).

### 2. Hostile Input, Output Escaping & Prompt-Injection Defenses
- **Fail-closed budgets:** Deterministic limits on per-file bytes, total bytes, nesting depth (≤ 64), symlink hops (≤ 16), and YAML alias expansion; exceeding any budget emits an explicit `UNANALYZED` finding.
- **Output escaping (`EscapedText`):** Escape ANSI sequences, bidi/invisible characters (`\u{XXXX}`), GitHub Actions workflow commands (`::...::`), active Markdown images/links, and defang URLs (`hxxps://`). **(2026-12-22 amendment):** Markdown and URLs are handled in the `markdown` renderer, which is not built yet (roadmap step 0.3-B2); `text` and `json` do the rest today.
- **Agent prompt-injection mitigation:** Truncate untrusted snippets to ≤ 120 escaped chars; structurally separate untrusted repo fields (`untrusted_path`, `untrusted_snippet`) from trusted tool metadata in JSON; agent/CI gates must decide on exit codes, never LLM prose.
- **Anti-spoofing scope header:** Every report prints `mode`, `base_oid`, `head_oid`, `files_scanned`, `files_skipped`, `db_sha256`, and `config_source`. If `base_oid == head_oid`, emit a prominent warning (`WARN: base and head are identical — nothing analyzed`) to expose `HEAD..HEAD` mistakes or tricks.

### 3. Suppression & Policy Hardening (`synvak.toml`)
- Strict `deny_unknown_fields` (fail-closed on typos).
- Forbid global signal wildcards (`signal_id = "*"`); require non-empty `reason` and cap `expires` at ≤ 365 days from `ref_time` (expired or over-cap suppressions emit a finding).
- Any change to `synvak.toml` in a PR emits a High finding and is never applied to that PR (`BaseConfig`).
- **Local checks (2026-12-22 amendment):** `watch` is a documented recipe on top of `diff` (ADR-0014), so `synvak` keeps no trusted state on disk. Document honestly in `SECURITY.md` that a local check defends against remote repo drift (`git pull`), whereas defending against a rogue local agent requires remote CI Required Status Checks on `main` (and hardware-backed keys outside the agent sandbox for human cryptographic approvals).

### 4. Supply Chain, Dependencies, Releases & Self-Protection
- **Minimal, audited dependencies:** Commit `Cargo.lock`; enforce `cargo-deny` (`unknown-registry`, `unknown-git`, `yanked`, `unmaintained` = `deny`; licenses compatible with `MIT OR Apache-2.0`; ban archived crates like `serde_yaml`) in CI, and check for new advisories on a schedule with `cargo deny check advisories`. New crates require `CODEOWNERS` review checking `unsafe`, proc-macros, and `build.rs`. `synvak`'s own `build.rs` may never access the network or paths outside the repo.
- **Reproducible builds & provenance:** Pin `rust-toolchain.toml`, `codegen-units = 1`, `lto = true`, `SOURCE_DATE_EPOCH`, remap `$PWD` and `$CARGO_HOME`. From v0.1, publish **GitHub Artifact Attestations (SLSA provenance)** for every binary on all OSes. Automated bit-for-bit reproducibility verification (Linux x86_64 dual-directory build) is deferred until after `v0.1.0`; never claim reproducibility before it is verified. Never ship npm/PyPI binary-downloader wrappers.
- **Checksums, provenance & SBOM:** Publish `SHA256SUMS` (covered by the artifact attestations) and a CycloneDX JSON SBOM. Standalone detached signatures (e.g., minisign) and any post-quantum migration are deferred until users request offline verification; adding them requires a new ADR.
- **Repo self-protection:** `CODEOWNERS` (required approval once there are ≥ 2 maintainers, ADR-0010) + CI `review:policy-change` banner on `clippy.toml`, `deny.toml`, `.github/**`, `db/**`, `tests/**`, `Cargo.toml`, `Cargo.lock`, `AGENTS.md`, `SECURITY.md`, `.gitignore`, `.gitattributes`; CI check failing if any tracked file matches local/private working directories, AI agent harness configs, `.env*`, or private key headers.

## Alternatives Considered

- **Claiming bit-for-bit reproducible builds on all 3 OSes without verification:** Rejected as dishonest given macOS linker/codesign and Windows MSVC timestamp quirks.
- **Embedding a private signing key in `synvak` to sign local reports:** Rejected as cryptographically broken (any local agent can extract a key from an open-source binary).

## Consequences

- **Positive:** Closes real-world `.git/config` RCE vectors, rogue-agent policy tampering, `HEAD..HEAD` spoofing, suppression abuse, and supply-chain attacks with honest, verifiable trust boundaries.
- **Negative:** Slightly higher review rigor when adding dependencies or editing policy files (intentional friction).
