# Security Policy

## Threat Model & Core Invariants

`synvak` inspects untrusted repositories and pull requests. We assume the audited repository and PR `head` tree are **100% attacker-controlled** (filenames, symlinks, encodings, malformed JSON/YAML/TOML, zlib bombs, binaries, `.git/config`, and commit timestamps).

### Hard Invariants
1. **Never execute analyzed code:** Static inspection of git objects and metadata only.
2. **Offline by default:** No ambient network calls during `audit`, `diff`, `explain`, or `build.rs`.
3. **Read git objects directly:** Never follow filesystem symlinks outside the git tree.
4. **Untrusted config isolation:** Policy/suppression config (`synvak.toml`, when introduced) is read exclusively from `BaseConfig`, never from PR `head` or from the audited repository during `audit`.
5. **Hardened git access:** Repositories are opened in `gix` isolated mode (`Options::isolated()`): system, user, and environment configuration (including `GIT_*` variables) is ignored and `include`/`includeIf` are not followed. The repository's own `config` is still read, because gix needs it to learn the repository format and object hash; synvak only reads objects and never runs hooks, fsmonitor, filters, or other commands it configures. Local `.git/config` hazards emit diagnostics to `stderr` only.

## Hostile Input & Output Defenses

- **Fail-closed budgets:** Deterministic byte, nesting depth (`<= 64`), symlink hop (`<= 16`), and tree-walk limits prevent OOM and stack overflow. Exceeding a Tier 1 budget emits an `UNANALYZED` finding with `high` severity.
- **Output escaping (`EscapedText`):** Control characters (`C0`, `DEL`, `C1`), bidi/invisible code points, GitHub Actions workflow commands (`::...::`), and active Markdown links/images are escaped or defanged (`hxxps://`).
- **Prompt-injection mitigation:** Untrusted snippets are truncated to `<= 120` escaped characters and structurally separated (`untrusted_path`, `untrusted_snippet`) from trusted tool metadata in JSON output.
- **Scope header:** Every report includes `mode`, `base_oid`, `head_oid`, `files_scanned`, `files_skipped`, `db_sha256`, and `config_source`, plus an explicit warning if `base_oid == head_oid`.

## Trust Boundaries (`watch` & CI)

- `synvak watch` (planned for `v0.2.x`–`v0.3.0`) stores trusted state outside `.git/` with `0600` permissions and defends against **remote repository drift** across `git pull`.
- Local git hooks cannot stop a rogue process running with the user's own OS permissions. Enforcing guarantees against compromised local environments or untrusted PRs requires **remote CI Required Status Checks** on protected branches (`main`).

## Supply Chain & Releases

- `Cargo.lock` is committed and verified with `cargo-deny` in CI (`unknown-registry`, `unknown-git`, `yanked`, `unmaintained`, and banned crates like `serde_yaml`).
- Releases publish `SHA256SUMS`, CycloneDX SBOM, and GitHub Artifact Attestations (SLSA provenance) from a human-approved `release` environment.

## Reporting a Vulnerability

Please report security vulnerabilities privately using **GitHub Security Advisories** on `github.com/synvak/synvak` rather than opening a public issue. Include reproduction steps, affected version, and impact. We will acknowledge receipt within 72 hours and coordinate a fix before public disclosure.
