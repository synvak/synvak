# Tools coverage

Inventory of the embedded `synvak-db` entries, their tools, gates,
triggers, severities, fixtures, and incident coverage as of 2027-01-01
(branch `feat/benchmark-suite`). Read-only analysis; no database entry,
fixture, or script was modified.

## Sources

- `crates/synvak-db/db/entries/*/*.toml` — 31 entries
- `crates/synvak-db/db/fixtures/*/fixture.toml` — 31 fixture directories
- `docs/calibration/incidents.toml` — 28 inert incident cases
- `docs/calibration/quality-campaign.md` — campaign 2026-12-31 results
- `docs/roadmap.md` — five 2026 campaigns
- `crates/synvak-core/src/analyzers/signals.rs` — severity and signal
  derivation (`entry_severity` at lines 40–58, `entry_finding` at lines
  80–93)
- `scripts/list-stale-entries.py` — stale-entry check

## Summary counts

| Quantity | Count | Source |
| --- | --- | --- |
| Database entries | 31 | `crates/synvak-db/db/entries/` |
| Distinct tools | 18 | `[[tools]]` blocks in all entries |
| Tool references | 35 | `[[tools]]` blocks (entries can list several tools) |
| Fixture directories | 31 | `crates/synvak-db/db/fixtures/` |
| Fixture cases | 135 (89 match, 46 no_match) | all `fixture.toml` files |
| Incident cases | 28 (25 match, 2 no_high_or_critical, 1 clean) | `docs/calibration/incidents.toml` |
| Stale entries | 0 of 31 | `python3 scripts/list-stale-entries.py` |

Entries by category: `agent` 14, `pkg` 7, `ide` 5, `shell` 2, `vcs` 2,
`build` 1. Formats: `jsonc` 10, `json` 9, `text` 9, `toml` 2, `yaml` 1.
All 31 entries have `status = "active"`; 30 have
`effect = "direct_execution"` and one (`agent.cursor.rules`) has
`effect = "agent_instruction"`.

Derived entry severity (`entry_severity`, `signals.rs:40-58`):
`critical` 3, `high` 17, `medium` 9, `low` 2. Severity is not stored in
the entry TOML; it is computed from `status`, `effect`, and each tool's
`trigger`/`gate`. Every entry match emits `SVK1001` (`entry_finding`,
`signals.rs:80-93`); other analyzers can add `SVK5001`–`SVK5005`
findings on the same tree.

## Per-entry table

Every entry has a same-named fixture directory at
`crates/synvak-db/db/fixtures/<entry-id>/fixture.toml`. The fixture
column gives `match / no_match` case counts for that directory. The entry
file path is relative to `crates/synvak-db/db/entries/`; its stem equals
the entry `id`. `—` means no incident case references the entry in
`expected_db_entries`.

| Entry id / file | Globs (`paths`) | Tools (name: trigger, gate) | Severity | Signals | Fixture m/n | Incident cases | Notes |
| --- | --- | --- | --- | --- | --- | --- | --- |
| `agent.claude.dangerous-env` / `agent/agent.claude.dangerous-env.toml` | `.claude/settings.json`, `.claude/settings.local.json` | claude-code: auto_after_consent, trust | high | SVK1001 | 30/5 | — | `key_name_matches` env names + `NODE_TLS_REJECT_UNAUTHORIZED=0` |
| `agent.claude.helper-commands` / `agent/agent.claude.helper-commands.toml` | `.claude/settings.json`, `.claude/settings.local.json` | claude-code: auto_after_consent, trust | high | SVK1001 | 8/2 | — | 7 `script_ref_fields` (statusLine, fileSuggestion, apiKeyHelper, AWS/GCP helpers, otelHeadersHelper) |
| `agent.claude.hooks` / `agent/agent.claude.hooks.toml` | `.claude/settings.json`, `.claude/settings.local.json` | claude-code: auto_after_consent, trust; cursor: auto, none | critical | SVK1001 | 4/3 | claude-hooks-added-in-pr, campaign-miasma, campaign-hades, campaign-chaindrop, campaign-testmetest, campaign-chaindrop-scripts-only, campaign-testmetest-script-only, campaign-ai-hulud | Two tools; Cursor loads Claude project hooks by default with trust off |
| `agent.claude.mcp-approvals` / `agent/agent.claude.mcp-approvals.toml` | `.claude/settings.json`, `.claude/settings.local.json` | claude-code: auto_after_consent, trust | high | SVK1001 | 4/3 | — | Approves project `.mcp.json` servers |
| `agent.claude.mcp-headers-helper` / `agent/agent.claude.mcp-headers-helper.toml` | `.mcp.json` | claude-code: auto_after_consent, trust | high | SVK1001 | 3/2 | — | `mcpServers.*.headersHelper` |
| `agent.claude.mcp-servers` / `agent/agent.claude.mcp-servers.toml` | `.mcp.json` | claude-code: auto_after_consent, prompt | high | SVK1001 | 1/1 | mcp-server-added-in-pr | stdio MCP server command |
| `agent.cursor.hooks` / `agent/agent.cursor.hooks.toml` | `.cursor/hooks.json` | cursor: auto, none | critical | SVK1001 | 1/1 | cursor-hook-workspace-open, cursor-hook-script-only | JSONC; workspace trust off by default |
| `agent.cursor.mcp-servers` / `agent/agent.cursor.mcp-servers.toml` | `.cursor/mcp.json` | cursor: auto_after_consent, prompt | high | SVK1001 | 1/1 | campaign-testmetest, campaign-testmetest-cursor-only, cursor-mcp-script-only | Local MCP server command |
| `agent.cursor.rules` / `agent/agent.cursor.rules.toml` | `.cursor/rules/**/*.mdc` | cursor: auto, none | low | SVK1001 | 2/2 | campaign-cursor-rules-only | `effect = "agent_instruction"` forces `low` |
| `agent.cursor.worktrees` / `agent/agent.cursor.worktrees.toml` | `.cursor/worktrees.json` | cursor: auto, none | critical | SVK1001 | 3/3 | — | `setup-worktree*` keys |
| `agent.gemini.hooks` / `agent/agent.gemini.hooks.toml` | `.gemini/settings.json` | gemini-cli: auto_after_consent, trust | high | SVK1001 | 1/1 | campaign-miasma, campaign-miasma-gemini-only, campaign-hades, campaign-testmetest, gemini-hook-script-only, campaign-ai-hulud | JSONC lifecycle hooks |
| `agent.gemini.mcp-servers` / `agent/agent.gemini.mcp-servers.toml` | `.gemini/settings.json` | gemini-cli: auto_after_consent, trust | high | SVK1001 | 2/1 | — | `mcpServers` and `mcp.serverCommand` |
| `agent.gemini.sandbox-image` / `agent/agent.gemini.sandbox-image.toml` | `.gemini/settings.json` | gemini-cli: auto_after_consent, trust | high | SVK1001 | 1/1 | — | `tools.sandbox.image` |
| `agent.gemini.tool-commands` / `agent/agent.gemini.tool-commands.toml` | `.gemini/settings.json` | gemini-cli: auto_after_consent, trust | high | SVK1001 | 3/1 | — | `tools.discoveryCommand`, `tools.callCommand`, `tools.shell.pager` |
| `build.make.makefile` / `build/build.make.makefile.toml` | `GNUmakefile`, `makefile`, `Makefile` | make: conventional_command, none | medium | SVK1001 | 1/1 | campaign-testmetest | `case_sensitive = true` |
| `ide.devcontainer.lifecycle-hooks` / `ide/ide.devcontainer.lifecycle-hooks.toml` | `.devcontainer/devcontainer.json`, `.devcontainer.json`, `.devcontainer/*/devcontainer.json` | devcontainers: auto_after_consent, prompt; vscode: auto_after_consent, prompt | high | SVK1001 | 1/1 | — | Two tools; six lifecycle command keys |
| `ide.neovim.exrc` / `ide/ide.neovim.exrc.toml` | `.nvim.lua`, `.nvimrc`, `.exrc` | neovim: auto_after_consent, opt_in; vim: auto_after_consent, opt_in | high | SVK1001 | 1/1 | — | Two tools; exrc opt-in |
| `ide.vscode.mcp-servers` / `ide/ide.vscode.mcp-servers.toml` | `.vscode/mcp.json` | vscode: auto_after_consent, trust | high | SVK1001 | 1/1 | — | stdio server under `servers` |
| `ide.vscode.settings-exec` / `ide/ide.vscode.settings-exec.toml` | `.vscode/settings.json` | vscode: auto_after_consent, trust | high | SVK1001 | 1/1 | — | 8 executable/profile path keys |
| `ide.vscode.tasks-folder-open` / `ide/ide.vscode.tasks-folder-open.toml` | `.vscode/tasks.json` | vscode: auto_after_consent, trust | high | SVK1001 | 6/2 | vscode-folder-open-x25-script-change, jsonc-duplicate-key-parser-confusion, dir-symlink-projection-hiding-vscode-task, campaign-miasma, campaign-hades, campaign-chaindrop, campaign-testmetest, campaign-chaindrop-scripts-only, campaign-testmetest-script-only, campaign-ai-hulud | `tasks[].runOptions.runOn == folderOpen` (case-insensitive) |
| `pkg.cargo.build-script` / `pkg/pkg.cargo.build-script.toml` | `build.rs`, `**/build.rs` | cargo: conventional_command, none | medium | SVK1001 | 1/1 | cargo-build-script-modified-in-place | — |
| `pkg.cargo.config-override` / `pkg/pkg.cargo.config-override.toml` | `.cargo/config.toml`, `.cargo/config` | cargo: conventional_command, none | medium | SVK1001 | 1/1 | — | — |
| `pkg.composer.scripts` / `pkg/pkg.composer.scripts.toml` | `composer.json`, `**/composer.json` | composer: conventional_command, none | medium | SVK1001 | 1/1 | campaign-testmetest, campaign-testmetest-script-only | Six install/update/autoload events |
| `pkg.npm.binding-gyp` / `pkg/pkg.npm.binding-gyp.toml` | `binding.gyp`, `**/binding.gyp` | npm: conventional_command, none | medium | SVK1001 | 2/2 | campaign-miasma-binding-gyp | node-gyp rebuild during install |
| `pkg.npm.install-scripts` / `pkg/pkg.npm.install-scripts.toml` | `package.json` | npm: conventional_command, none | medium | SVK1001 | 2/1 | npm-postinstall-added-in-pr | Seven install/prepare lifecycle keys |
| `pkg.python.conftest` / `pkg/pkg.python.conftest.toml` | `conftest.py`, `**/conftest.py` | pytest: conventional_command, none | medium | SVK1001 | 1/1 | — | — |
| `pkg.python.setup-py` / `pkg/pkg.python.setup-py.toml` | `setup.py` | pip: conventional_command, none | medium | SVK1001 | 1/1 | — | — |
| `shell.direnv.envrc` / `shell/shell.direnv.envrc.toml` | `**/.envrc` | direnv: auto_after_consent, trust | high | SVK1001 | 2/1 | — | Platforms: linux, macos (not windows) |
| `shell.mise.config` / `shell/shell.mise.config.toml` | `mise.toml`, `.mise.toml`, `.mise/config.toml`, `mise.local.toml`, `.mise.local.toml` | mise: auto_after_consent, trust | high | SVK1001 | 1/1 | — | — |
| `vcs.husky.git-hooks` / `vcs/vcs.husky.git-hooks.toml` | `.husky/pre-commit`, `.husky/post-checkout`, `.husky/post-merge`, `.husky/post-rewrite`, `.husky/pre-push`, `.husky/commit-msg`, `.husky/prepare-commit-msg` | husky: conventional_command, none; git: conventional_command, opt_in | medium | SVK1001 | 1/1 | husky-hook-plus-symlink-mode-transition | Two tools |
| `vcs.precommit.config` / `vcs/vcs.precommit.config.toml` | `.pre-commit-config.yaml` | pre-commit: conventional_command, opt_in | low | SVK1001 | 1/1 | — | Low via conventional_command + opt_in |

## Per-tool aggregation

| Tool | Entries | Severity distribution | Gates | Triggers | Launch mechanism | Entries |
| --- | --- | --- | --- | --- | --- | --- |
| claude-code | 6 | high 5, critical 1 | trust 5, prompt 1 | auto_after_consent 6 | Project settings hooks, helper/credential commands, dangerous `env` map, MCP server and `headersHelper` in `.mcp.json`, MCP server approvals | `agent.claude.dangerous-env`, `agent.claude.helper-commands`, `agent.claude.hooks`, `agent.claude.mcp-approvals`, `agent.claude.mcp-headers-helper`, `agent.claude.mcp-servers` |
| cursor | 5 | critical 3, high 1, low 1 | none 4, prompt 1 | auto 4, auto_after_consent 1 | Project hooks (`.cursor/hooks.json`), MCP servers (`.cursor/mcp.json`), agent rules (`.cursor/rules/**/*.mdc`), worktree setup (`.cursor/worktrees.json`), and Claude project hooks loaded by Cursor | `agent.claude.hooks`, `agent.cursor.hooks`, `agent.cursor.mcp-servers`, `agent.cursor.rules`, `agent.cursor.worktrees` |
| gemini-cli | 4 | high 4 | trust 4 | auto_after_consent 4 | `.gemini/settings.json` lifecycle hooks, MCP servers, sandbox container image, custom tool and pager commands | `agent.gemini.hooks`, `agent.gemini.mcp-servers`, `agent.gemini.sandbox-image`, `agent.gemini.tool-commands` |
| vscode | 4 | high 4 | trust 3, prompt 1 | auto_after_consent 4 | Workspace `folderOpen` tasks, MCP servers, executable path overrides in settings, dev container lifecycle commands | `ide.devcontainer.lifecycle-hooks`, `ide.vscode.mcp-servers`, `ide.vscode.settings-exec`, `ide.vscode.tasks-folder-open` |
| cargo | 2 | medium 2 | none 2 | conventional_command 2 | `build.rs` build scripts, `.cargo/config*` overrides | `pkg.cargo.build-script`, `pkg.cargo.config-override` |
| npm | 2 | medium 2 | none 2 | conventional_command 2 | `package.json` install/prepare lifecycle scripts, `binding.gyp` node-gyp rebuild | `pkg.npm.binding-gyp`, `pkg.npm.install-scripts` |
| make | 1 | medium 1 | none 1 | conventional_command 1 | Makefile recipes | `build.make.makefile` |
| composer | 1 | medium 1 | none 1 | conventional_command 1 | `composer.json` install/update/autoload scripts | `pkg.composer.scripts` |
| pytest | 1 | medium 1 | none 1 | conventional_command 1 | Automatic `conftest.py` import during collection | `pkg.python.conftest` |
| pip | 1 | medium 1 | none 1 | conventional_command 1 | `setup.py` execution on install or metadata build | `pkg.python.setup-py` |
| devcontainers | 1 | high 1 | prompt 1 | auto_after_consent 1 | `devcontainer.json` lifecycle commands | `ide.devcontainer.lifecycle-hooks` |
| neovim | 1 | high 1 | opt_in 1 | auto_after_consent 1 | `exrc` local startup files (`.nvim.lua`, `.nvimrc`, `.exrc`) | `ide.neovim.exrc` |
| vim | 1 | high 1 | opt_in 1 | auto_after_consent 1 | `exrc` local startup files (`.nvimrc`, `.exrc`) | `ide.neovim.exrc` |
| direnv | 1 | high 1 | trust 1 | auto_after_consent 1 | `.envrc` loaded before each prompt after allow | `shell.direnv.envrc` |
| mise | 1 | high 1 | trust 1 | auto_after_consent 1 | `mise.toml` env and enter/leave hooks on directory entry | `shell.mise.config` |
| husky | 1 | medium 1 | none 1 | conventional_command 1 | `.husky/*` Git hook scripts | `vcs.husky.git-hooks` |
| git | 1 | medium 1 | opt_in 1 | conventional_command 1 | Git hooks via `.husky/` entry | `vcs.husky.git-hooks` |
| pre-commit | 1 | low 1 | opt_in 1 | conventional_command 1 | `.pre-commit-config.yaml` hook framework | `vcs.precommit.config` |

Gate totals across the 35 tool references: `none` 13, `trust` 14,
`prompt` 4, `opt_in` 4. Trigger totals: `auto` 4,
`auto_after_consent` 20, `conventional_command` 11.

## Campaign cross-check

The five 2026 campaigns named in `docs/roadmap.md:27` are represented by
inert cases in `docs/calibration/incidents.toml`. Assumptions about
layouts not fully shown by the primary sources are recorded in comments
in that file.

| Campaign | Incident case(s) | Files / launchers in the case | `db` entries covering them today |
| --- | --- | --- | --- |
| Miasma | `campaign-miasma`, `campaign-miasma-gemini-only`, `campaign-miasma-binding-gyp` | `.claude/settings.json` SessionStart hook, `.gemini/settings.json` SessionStart hook, `.vscode/tasks.json` folderOpen task, all launching `.github/setup.js`; `binding.gyp` running `index.js` through gyp command expansion with no install script | `agent.claude.hooks`, `agent.gemini.hooks`, `ide.vscode.tasks-folder-open`, `pkg.npm.binding-gyp` |
| Hades | `campaign-hades` | Claude and Gemini SessionStart hooks and a VS Code folderOpen task launching `.github/setup.js`; `package.json` `test` script runs it but is not expected to be reported | `agent.claude.hooks`, `agent.gemini.hooks`, `ide.vscode.tasks-folder-open` |
| ChainDrop | `campaign-chaindrop`, `campaign-chaindrop-scripts-only` | Crossed loaders: Claude SessionStart hook runs `.vscode/setup.mjs`; VS Code folderOpen task runs `.claude/setup.mjs` | `agent.claude.hooks`, `ide.vscode.tasks-folder-open` |
| testmetest | `campaign-testmetest`, `campaign-testmetest-script-only`, `campaign-testmetest-cursor-only` | Claude and Gemini SessionStart hooks, Cursor MCP server in `.cursor/mcp.json`, VS Code folderOpen task, Composer `post-install-cmd`, and a Makefile target launching `.github/init.js` | `agent.claude.hooks`, `agent.gemini.hooks`, `agent.cursor.mcp-servers`, `ide.vscode.tasks-folder-open`, `pkg.composer.scripts`, `build.make.makefile` |
| AI Hulud | `campaign-ai-hulud` | `.claude/settings.json` replaced with a SessionStart hook, a Gemini SessionStart hook, and a VS Code folderOpen task launching `.github/setup.js` | `agent.claude.hooks`, `agent.gemini.hooks`, `ide.vscode.tasks-folder-open` |

Related case: `campaign-cursor-rules-only` (derived from 2026 campaigns)
adds `.cursor/rules/setup.mdc` and is covered by `agent.cursor.rules`;
that entry cites the Miasma incident URL in its `evidence`
(`crates/synvak-db/db/entries/agent/agent.cursor.rules.toml`). The
roadmap notes that four of the campaigns used Cursor rule files
(`docs/roadmap.md:50`).

## Coverage observations

1. **Fixtures are complete; incident coverage is not.** All 31 entries
   have a fixture directory (135 cases: 89 match, 46 no_match; matches the
   quality campaign's 89/89 and 46/46). 18 entries have no incident case
   in `incidents.toml`: `agent.claude.dangerous-env`,
   `agent.claude.helper-commands`, `agent.claude.mcp-approvals`,
   `agent.claude.mcp-headers-helper`, `agent.cursor.worktrees`,
   `agent.gemini.mcp-servers`, `agent.gemini.sandbox-image`,
   `agent.gemini.tool-commands`, `ide.devcontainer.lifecycle-hooks`,
   `ide.neovim.exrc`, `ide.vscode.mcp-servers`,
   `ide.vscode.settings-exec`, `pkg.cargo.config-override`,
   `pkg.python.conftest`, `pkg.python.setup-py`, `shell.direnv.envrc`,
   `shell.mise.config`, `vcs.precommit.config`.
2. **Incident cases without a `db` entry are engine-only or benign.**
   5 of 28 cases expect no `expected_db_entries`: `symlink-escape-outside-repo`
   (`SVK5003`), `sensitive-ssh-key-filename-committed` (`SVK5005`), two
   `no_high_or_critical` controls (`benign-cursor-rules-low-only`,
   `benign-public-cert-pem-control`), and one `clean` control
   (`benign-code-edit-control`). The remaining 23 `match` cases expect
   `SVK1001` from at least one entry; two of them also expect an engine
   signal (`husky-hook-plus-symlink-mode-transition` adds `SVK5004`,
   `jsonc-duplicate-key-parser-confusion` adds `SVK5001`).
3. **Single-entry tools.** 12 of 18 tools are referenced by exactly one
   entry: `make`, `devcontainers`, `neovim`, `vim`, `composer`, `pytest`,
   `pip`, `direnv`, `mise`, `husky`, `git`, `pre-commit`. The other six
   are `claude-code` (6 entries), `cursor` (5), `gemini-cli` (4),
   `vscode` (4), `cargo` (2), `npm` (2).
4. **Incident files not matched by an entry path.** Of the 33 unique
   paths in `incidents.toml` base/head trees, 14 are entry paths or match
   an entry glob: `.claude/settings.json`, `.cursor/hooks.json`,
   `.cursor/mcp.json`, `.cursor/rules/setup.mdc`,
   `.cursor/rules/style.mdc`, `.gemini/settings.json`,
   `.husky/pre-commit`, `.mcp.json`, `.vscode/tasks.json`, `Makefile`,
   `binding.gyp`, `build.rs`, `composer.json`, and `package.json`.
   `package.json` is matched only for install lifecycle keys, so the
   Hades `test` script is intentionally not reported. Two paths are
   symlink/projection related (`.vscode` directory symlink and
   `hidden_cfg/tasks.json`, projected to `.vscode/tasks.json`). The
   other 17 paths map to no entry path: 10 payload/script targets reached
   through X25 script indirection (`scripts/init.sh`, `.github/setup.js`,
   `.github/init.js`, `.claude/setup.mjs`, `.vscode/setup.mjs`,
   `.gemini/hooks/start.js`, `.cursor/hooks/open.js`, `tools/open.js`,
   `tools/x.js`, `index.js`) and 7 engine/context files (`README.md`,
   `certs/ca.pem`, `docs/escape`, `id_rsa`, `src/lib.rs`,
   `tools/helper.sh`, `tools/real_helper.sh`).
5. **Stale-entry check.** `python3 scripts/list-stale-entries.py`
   exited 0 with output:

   ```text
   0 stale of 31 entries (older than 180 days on 2027-01-01)
   ```

## Data-integrity observations

- **Shared paths across entries.** Four path strings appear in more than
  one entry, because entries differ by matcher keys inside the same file:
  `.claude/settings.json` and `.claude/settings.local.json` in 4 entries
  (`agent.claude.dangerous-env`, `agent.claude.helper-commands`,
  `agent.claude.hooks`, `agent.claude.mcp-approvals`); `.mcp.json` in 2
  (`agent.claude.mcp-headers-helper`, `agent.claude.mcp-servers`);
  `.gemini/settings.json` in 4 (`agent.gemini.hooks`,
  `agent.gemini.mcp-servers`, `agent.gemini.sandbox-image`,
  `agent.gemini.tool-commands`).
- **All tool references are complete.** All 35 `[[tools]]` blocks carry
  both `trigger` and `gate`, using the schema values (`auto`,
  `auto_after_consent`, `conventional_command`; `none`, `prompt`, `trust`,
  `opt_in`). Trigger totals: `auto` 4, `auto_after_consent` 20,
  `conventional_command` 11. Gate totals: `none` 13, `trust` 14,
  `prompt` 4, `opt_in` 4.
- **No optional tool-version fields.** No entry or tool uses `since`,
  `until`, `builtin`, `status = "historical"`, or `status = "deprecated"`;
  all 31 are `active` and have at least one evidence record.
- **Identifier consistency.** Every entry `id` equals its file stem and
  its category directory; every fixture directory name equals an entry
  `id` (31/31, no orphan fixture directories).
- **Platforms.** 30 entries list `linux`, `macos`, and `windows`;
  `shell.direnv.envrc` lists `linux` and `macos` only
  (`crates/synvak-db/db/entries/shell/shell.direnv.envrc.toml`).
- **Severity is derived, not authored.** The entry TOMLs have no
  `severity` or `signals` field; `entry_severity` and `entry_finding` in
  `crates/synvak-core/src/analyzers/signals.rs:40-93` produce the values
  in the per-entry table.
- **Cursor rule severity exception.** `agent.cursor.rules` has tool
  `cursor` with `trigger = "auto"`, `gate = "none"` (which would derive
  `critical`), but `effect = "agent_instruction"` returns `low` before
  the tool loop (`signals.rs:43-45`).
