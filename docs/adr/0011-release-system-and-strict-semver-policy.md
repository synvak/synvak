# ADR-0011: Release System and Strict Semantic Versioning Policy

- **Status:** Accepted
- **Date:** 2026-12-04

## Context

`synvak` targets long-term adoption (5–15 years) as a deterministic security CLI and open database. Publishing noisy releases on every trivial commit erodes trust and churns CI pipelines, while poorly classified SemVer bumps or mutable release tags violate the exact supply-chain principles `synvak` enforces.

## Decision

### 1. Anti-Spam Discipline (Deliberate Releases Only)
- **No auto-release on merge to `main`.** Every release is deliberate and triggered only by a signed git tag (`git tag -s vX.Y.Z`) created by a maintainer after a release preparation PR.
- Changes strictly limited to `docs/`, `ci:`, `chore:`, or internal `refactor:` **never** trigger a standalone release; they accumulate until the next user-facing release.
- **Immediate hotfix exception:** A security vulnerability in `synvak`, a critical bug breaking CI or causing severe false negatives, or a major active public supply-chain incident warranting an urgent `db/` entry.

### 2. Strict SemVer 2.0.0 Semantics & Lockstep Versioning
- **Lockstep workspace versioning:** All three crates (`synvak-db`, `synvak-core`, `synvak-cli`) and the compiled `synvak-db.json` share a single version `vX.Y.Z` (`[workspace.package].version`). Schema contracts (`report_schema_version`, `db/schema/v1`) evolve independently and slowly (`1.0`, `1.1`, `2.0`).
- **Pre-1.0 (`0.X.Y`):** `0.X.0` marks planned phase milestones with real new capability (`0.1.0`, `0.2.0`, `0.3.0`...); `0.X.Y` is reserved for real bugs, serious false positives, or meaningful `db/` batches.
- **`1.0.0` graduation gate:** CLI surface, exit codes, `synvak.toml`, `report_schema_version = "1.0"`, `db/schema/v1`, and `SVK1001..` IDs validated on real repositories with no pending breaking changes. At least one pre-release (`v1.0.0-rc.1`) is mandatory before `1.0.0`.
- **PATCH (`1.0.1`, `1.0.2`):** Bug fixes, false-positive fixes, self-security patches, and corrections to existing `db/` entries (plus urgent active-incident `db/` hotfixes explicitly highlighted in `CHANGELOG.md`). Routine batches of *new* `db/` rules do **not** go in patches so users pinning patch versions are not surprised by sudden new CI failures.
- **MINOR (`1.1.0`, `1.2.0`):** New `SVK*` signals, routine batches of new `db/` entries, new ecosystems/lockfiles, optional additive CLI flags or JSON/DB fields (`1.1`), or MSRV bumps (ADR-0002). 100% backward-compatible with existing flags, exit codes, and `synvak.toml`.
- **MAJOR (`2.0.0`):** Only justified breaking changes (breaking CLI flags, exit code semantics, `synvak.toml` syntax, `report_schema_version` v2, or `db/schema/v2`). Requires a prior ADR, deprecation warnings in at least one preceding minor release where feasible, a pre-release (`v2.0.0-rc.1`), and a migration guide.
- **Support / EOL policy:** Only the latest major line is actively maintained. Upon releasing a new major (`2.0.0`), the previous major (`1.x`) receives **6 months of critical security hotfixes only** (branch `release/1.x` created on demand), then reaches EOL.

### 3. Immutable Tags & Hardened Release Pipeline (`release.yml`)
- **Immutable `v*` tags:** Protected via GitHub Tag Ruleset (no deletion or re-pointing ever). If a published release has a critical defect, never move the tag — publish `vX.Y.(Z+1)`, annotate the affected release notes (`cargo yank` if published to crates.io), and open a GitHub Security Advisory if security-related. Documentation for `synvak`'s GitHub Action recommends pinning by full commit SHA.
- **Release preparation PR (`release/vX.Y.Z`):** Bumps workspace version in `Cargo.toml`, compiles canonical `synvak-db.json`, and curates `CHANGELOG.md` (*Keep a Changelog* format: Security / Added / Changed / Fixed / Database — never a raw commit dump).
- **Hardened `release.yml` gates:**
  1. Verify tagged commit `vX.Y.Z` is on `main` (never an unreviewed branch) and matches both `Cargo.toml` and the top `CHANGELOG.md` entry.
  2. Pin all third-party GitHub Actions in `release.yml` to full commit SHAs.
  3. Build static binaries for Linux (`x86_64`, `aarch64`), macOS (`aarch64`, `x86_64`), and Windows (`x86_64`) with read-only permissions (`contents: read`), verifying bit-for-bit reproducibility on Linux x86_64.
  4. **Mandatory post-build smoke test** on all 3 OSes before drafting the release: verify `--version == vX.Y.Z`, identical cross-OS SHA-256 on a reference fixture, and valid `SHA256SUMS` + Ed25519 signatures.
  5. Isolate signing keys and write permissions (`contents: write`, `id-token: write`, `attestations: write`) exclusively to the final human-approved `release` environment job, publishing a **Draft Release** with binaries, `synvak-db.json`, `SHA256SUMS`, CycloneDX SBOM, Ed25519 signatures, and GitHub Artifact Attestations (SLSA).
  6. Decouple downstream package manager updates (Homebrew tap, winget, `cargo-binstall`) into post-publish jobs so third-party registry outages never break a GitHub Release.

## Alternatives Considered

- **Automated release on every merge to `main`:** Rejected because it generates version spam (`v1.0.1`..`v1.0.47`) for trivial docs/chore commits.
- **Independent SemVer per workspace crate:** Rejected as unnecessary maintenance overhead for a single-binary project.
- **Mutable major floating tags without rulesets:** Rejected as inconsistent with `synvak`'s own supply-chain security posture (B4).

## Consequences

- **Positive:** Every release carries clear, trustworthy user value; CI consumers are protected from surprise patch breakage; release tags are tamper-proof; signing credentials are strictly isolated.
- **Negative:** Slightly more deliberate ceremony before cutting a release (mitigated by full automation once the signed tag is pushed).
