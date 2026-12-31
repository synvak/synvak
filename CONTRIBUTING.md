# Contributing to synvak

Thanks for your interest in synvak. This guide covers how to contribute; the full rules live in [AGENTS.md](AGENTS.md) and the reasoning in [docs/adr/](docs/adr/README.md).

## Ways to contribute

- **Bug reports and questions**: open an issue. Report security problems privately as described in [SECURITY.md](SECURITY.md), never in a public issue.
- **Database entries**: add a file that runs code or expands trust without an explicit command (see below).
- **Code**: for the engine, the database tooling, or the CLI, pick a step from the [roadmap](docs/roadmap.md).

## Before you start

Read [AGENTS.md](AGENTS.md) and the ADRs that touch your change. Key rules:

- English for all code, comments, docs, commits, and `db/` ([ADR-0001](docs/adr/0001-adr-format-and-repo-language.md)).
- Determinism is non-negotiable: `BTreeMap`/`BTreeSet` only, no floats in `synvak-core` or `synvak-db`, no wall-clock time ([ADR-0006](docs/adr/0006-determinism-contract-and-testing-strategy.md)).
- No new dependencies without maintainer approval and a green `cargo deny` ([ADR-0007](docs/adr/0007-self-security-and-supply-chain.md)).
- Production Rust files: 250-line soft target, 350-line hard limit.

## Development setup

The toolchain is pinned in `rust-toolchain.toml`; `rustup` installs it automatically.

```sh
git clone https://github.com/synvak/synvak.git
cd synvak
cargo build --locked
```

## Before opening a pull request

Run every check locally:

```sh
cargo fmt --all -- --check
cargo clippy --all-targets -- -D warnings
cargo test --workspace --locked
cargo deny --all-features check
bash scripts/check-file-lines.sh
```

Pull requests:

- Use a Conventional Commit title (`feat`, `fix`, `db`, `docs`, `ci`, `chore`, `refactor`, `test`); `main` takes squash merges only.
- Keep them to about 500 lines, excluding `Cargo.lock` and fixtures, with no unrelated refactors.
- Never weaken tests, lints, `deny.toml`, or CI to make checks pass.
- No AI attribution trailers, secrets, or local scratch files.

## Adding a database entry

1. Check the inclusion rule: the file must execute code or expand trust **without an explicit user command**, or only instruct an AI agent (`effect = "agent_instruction"`) ([ADR-0005](docs/adr/0005-open-database-format-and-schema.md)).
2. Add `crates/synvak-db/db/entries/<category>/<id>.toml` with at least one primary `https://` evidence URL (official docs or source code) and its `checked_at` date.
3. Add `crates/synvak-db/db/fixtures/<id>/fixture.toml` with at least one `match` case and one `no_match` case. Payloads must be inert (`echo synvak-fixture`); never commit live autorun files.
4. Answer the six questions of [ADR-0018 §1](docs/adr/0018-detection-quality-bar.md) in the pull request.
5. Entry ids are permanent and never reused.

## License

By contributing, you agree that your code contributions are dual licensed under MIT OR Apache-2.0 and that contributions to `crates/synvak-db/db/` are dedicated under CC0-1.0 ([ADR-0003](docs/adr/0003-licensing-code-and-database.md)).
