# Security Policy

## Threat Model & Core Invariants

`synvak` inspects untrusted repositories and pull requests. We assume the audited repository and PR `head` tree are **100% attacker-controlled** (filenames, symlinks, encodings, malformed JSON/YAML/TOML, zlib bombs, binaries, `.git/config`, and commit timestamps).

### Hard Invariants
1. **Never execute analyzed code:** Static inspection of git objects and metadata only.
2. **Offline by default:** No ambient network calls during `audit`, `diff`, `explain`, or `build.rs`.
3. **Read git objects directly:** Never follow filesystem symlinks outside the git tree.
4. **Untrusted config isolation:** Policy/suppression config (`synvak.toml`) is read only from the `base` of a `diff` or from an explicit `--config` file, never from PR `head` or from the audited repository during `audit`. Changing it in a `diff` is itself a finding (`SVK9004`).
5. **Hardened git access:** Repositories are opened in `gix` isolated mode (`Options::isolated()`): system, user, and environment configuration (including `GIT_*` variables) is ignored and `include`/`includeIf` are not followed. The repository's own `config` is still read, because gix needs it to learn the repository format and object hash; synvak only reads objects and never runs hooks, fsmonitor, filters, or other commands it configures. synvak does not warn about dangerous settings in the local `.git/config`; Git itself may act on them.

## Hostile Input & Output Defenses

- **Fail-closed budgets:** Deterministic byte, nesting depth (`<= 64`), symlink hop (`<= 16`), and tree-walk limits bound memory and stack use. Exceeding a Tier 1 budget emits an `UNANALYZED` finding with `high` severity, or `critical` if the path matches a `critical` database entry. In `diff`, an unchanged strict JSON file with a syntax error is reported as `medium` instead of `high`, unless its tool may still read it ([ADR-0009](docs/adr/0009-output-formats-exit-codes-and-signal-ids.md) §4).
- **Output escaping (`EscapedText`):** Control characters (`C0`, `DEL`, `C1`), bidi/invisible code points, and GitHub Actions workflow commands (`::...::`) are escaped. Links and URLs are not disabled, so do not open one just because a report shows it.
- **Prompt-injection mitigation:** Untrusted snippets are truncated to `<= 120` escaped characters and structurally separated (`untrusted_path`, `untrusted_snippet`) from trusted tool metadata in JSON output.
- **Scope header:** Every report includes `mode`, `base_oid` (in `diff`), `head_oid`, `files_scanned`, `files_skipped`, `db_sha256`, and `config_source`, plus an explicit warning if `base_oid == head_oid`.

## Trust Boundaries (Local Checks & CI)

- A local check, by hand or in a Git hook, defends against **remote repository drift**: what a `git pull` brings that was not there before.
- Local git hooks cannot stop a rogue process running with the user's own OS permissions. Enforcing guarantees against compromised local environments or untrusted PRs requires **remote CI Required Status Checks** on protected branches (`main`).

## Supply Chain & Releases

- `Cargo.lock` is committed and verified with `cargo-deny` in CI (`unknown-registry`, `unknown-git`, `yanked`, `unmaintained`, and banned crates like `serde_yaml`).
- Releases publish `SHA256SUMS`, a CycloneDX SBOM, and GitHub Artifact Attestations (SLSA provenance). The maintainer publishes each draft release by hand and approves each crates.io upload.

## Supported Versions

Until `2.0.0`, only the latest release receives security fixes ([ADR-0011](docs/adr/0011-release-system-and-strict-semver-policy.md)).

## Reporting a Vulnerability

Please report security vulnerabilities privately using **GitHub Security Advisories** on `github.com/synvak/synvak` rather than opening a public issue. Include reproduction steps, affected version, and impact. We will acknowledge receipt within 72 hours and coordinate a fix before public disclosure.
