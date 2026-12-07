# Changelog

All notable changes to `synvak` will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html)
as specified in [ADR-0011](docs/adr/0011-release-system-and-strict-semver-policy.md).

## [Unreleased]

### Security

- Isolated git object reading via `gix` without executing analyzed code, following host symlinks outside the repository tree, or reading untrusted git configuration (ADR-0007).
- Fail-closed rejection of SHA-256 repositories and git alternates (`exit 2`), plus bounded parsing depth, file size, and symlink hop limits emitting explicit `UNANALYZED` findings.
- Output escaping (`EscapedText`) for ANSI sequences, bidirectional/invisible Unicode controls, GitHub Actions workflow commands, active Markdown links/images, and URL defanging, with structural separation of untrusted fields in JSON output.
- Hardened release workflow with SHA-pinned GitHub Actions, isolated write permissions in the `release` environment, `SHA256SUMS`, CycloneDX SBOM, and GitHub Artifact Attestations (SLSA provenance).

### Added

- Unified `diff(base, head)` and `audit(head)` deterministic analysis engine (`synvak-core`) with bit-for-bit identical output across Linux, macOS, and Windows (ADR-0006).
- CLI (`synvak-cli`) with `audit`, `diff`, `explain`, `--format text|json`, `--fail-on`, `--color`, `--repo`, and documented exit codes `0..=3` (ADR-0009).
- Analyzers for autorun database matches (`SVK1xxx`), executable mode transitions (`A7c`), symlink anomalies (`X6`), JSON/JSONC duplicate keys (`X22`), direct local script indirection (`X25`), and sensitive filename heuristics (`D2a`).
- Canonical RFC 8785 `synvak-db.json` compiler and `export_db` example for release distribution (`synvak-db`).
- `cargo-binstall` package metadata in `synvak-cli`.

### Database

- Initial v1 open database (`db/`, CC0-1.0) with 18 evidence-backed autorun and trust-expansion entries and inert virtual-tree fixtures across `agent`, `build`, `ide`, `pkg`, `shell`, and `vcs`:
  - `agent.claude.hooks`, `agent.claude.mcp-servers`
  - `build.make.makefile`
  - `ide.devcontainer.lifecycle-hooks`, `ide.neovim.exrc`, `ide.vscode.mcp-servers`, `ide.vscode.settings-exec`, `ide.vscode.tasks-folder-open`
  - `pkg.cargo.build-script`, `pkg.cargo.config-override`, `pkg.composer.scripts`, `pkg.npm.install-scripts`, `pkg.python.conftest`, `pkg.python.setup-py`
  - `shell.direnv.envrc`, `shell.mise.config`
  - `vcs.husky.git-hooks`, `vcs.precommit.config`
