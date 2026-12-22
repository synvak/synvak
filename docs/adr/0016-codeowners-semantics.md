# ADR-0016: `CODEOWNERS` Semantics and Weakening Detection (C5)

- **Status:** Accepted
- **Date:** 2026-12-22

## Context

`CODEOWNERS` decides who must approve a change. GitHub reads it from the **base** branch of a pull request, so a PR that weakens it still needs the old approvals; the damage comes **after** the merge, when a later PR touches a path that lost its owners. ADR-0014 schedules a semantic check for this (C5) in `v0.2.0`.

A text diff is not enough: one approval from **any** listed owner satisfies a rule, the **last** matching pattern wins, and a file in a higher-precedence location silently replaces the others.

Facts below come from two sources, and the parser must keep them apart:

- **[D] Documented:** GitHub Docs, [About code owners](https://docs.github.com/en/repositories/managing-your-repositorys-settings-and-features/customizing-your-repository/about-code-owners).
- **[O] Observed on 2026-12-22** through the REST endpoint `GET /repos/{owner}/{repo}/codeowners/errors`, in a test repository. It shows which file GitHub loads and which lines it rejects, **not** which owners it assigns to a path. Observed behavior is undocumented and may change.

| Topic | Fact |
|---|---|
| Locations | `.github/`, then root, then `docs/`; the first one found wins, even if empty [D, O] |
| File name | ASCII case variants of the file or directory name load and take precedence too (`.github/codeowners`, `.GitHub/CODEOWNERS`) [O] |
| Symlink as the file | Followed; a dangling or out-of-repository link still hides lower-precedence files [O] |
| Directory named `CODEOWNERS`, symlinked `.github` | Ignored [O] |
| Size | Must be under 3 MB [D]; 3,145,728 bytes loads and 3,145,729 does not, but still hides lower-precedence files [O] |
| Invalid line | Skipped [D] |
| Rule without owners | Valid; the path has no owners [D] |
| Owner that does not exist or lacks write access | Not assigned [D] |
| Several lines with the same pattern | Only the last one applies [D] |
| `!`, `[ ]`, `\#` | Do not work [D]; `[ ]` is reported as an error, `!` and `\#` are not [O] |
| Separators | Space and tab. NBSP, other Unicode spaces, VT, FF, and a lone CR do not separate (inferred from the reported errors), and nothing warns about the owner written after them [O] |
| CRLF line endings | Accepted without errors [O] |
| `#` after the pattern starts | Starts an inline comment [D]; the rest of the line is not validated [O] |

## Decision

### 1. Scope
- **GitHub semantics only.** GitLab sections and per-section precedence are out of scope for `v0.2.0`; a section header is an uncertain line (§3).
- C5 compares `base` with `head`. In `audit` (empty `base`) it emits neither `SVK5007` nor `SVK9002`, and a missing `CODEOWNERS` is not a finding.
- Findings use the new permanent ID **`SVK5007`** ("`CODEOWNERS` ownership weakening"), suppressible from the `base` `synvak.toml` like any non-`SVK9xxx` signal.

### 2. Effective File
- For each location, in precedence order, collect the entries whose directory and file names match under **ASCII case folding**. Directories are ignored.
- One regular blob (`100644`, `100755`, or legacy `100664`) is the effective file. Any other shape is **unresolved**: a symlink, a gitlink, several case variants in one location, or an entry skipped during the walk. An unresolved location hides lower-precedence ones and is never treated as "absent".
- C5 always compares the effective `base` rules with the effective `head` rules, whichever locations they come from. Deleting `.github/CODEOWNERS` therefore compares it with the root file it reveals.
- Size, checked from the object header **before** reading:

| Bytes | Treatment |
|---|---|
| < 3,000,000 | Analyzed |
| 3,000,000 to 3,145,728 | Whole file unanalyzed (§4): documentation and observation disagree on what "3 MB" means |
| > 3,145,728 | Treated as a file GitHub does not load: no owners |

### 3. Strict-by-Default Parser
- Lines end at LF; one CR directly before the LF is dropped. A line is **certain** only if it has one of these forms:
  - **Blank:** only spaces and tabs.
  - **Comment:** the first byte is `#`.
  - **Rule:** a pattern at the first byte, then zero or more owners, each preceded by spaces or tabs. A token that starts with `#` begins a comment, and nothing after it counts as an owner.
- A certain **pattern** uses printable ASCII only, without `\`, `[`, `]`, `?`, `#`, or a leading `!`. It has no empty, `.`, or `..` segment, `**` appears only as a whole segment, and a lone `/` is excluded.
- A certain **owner** is `@name`, `@org/team`, or `local@domain.tld`. Names and teams use ASCII letters, digits, `-`, and `_`. One malformed owner makes the whole line uncertain.
- Everything else is **uncertain**, including indented lines, a first line with a BOM, NUL, invalid UTF-8, unusual separators, escaped spaces, section headers, and over-long patterns.
- synvak never guesses whether GitHub would apply or skip an uncertain line, and an uncertain line never preserves ownership: a certain `base` rule with no certain counterpart in `head` counts as removed, even if an uncertain line resembles it.
- Each file is reduced to its **last** certain line per pattern, kept at that line's position, before comparing, so owners split across lines need no special case.
- Owners are compared **byte for byte**. A case change, or an email replacing a `@user`, is a different owner.
- Patterns are a third dialect, separate from `analyzers/glob.rs` and `.gitattributes`: case-sensitive and without negation or character ranges. The matcher is iterative and follows these rules; every example in GitHub Docs is a required test:
  - A pattern with no `/`, or only a trailing one, matches at any depth. Any other `/` anchors it to the repository root.
  - `*` never crosses `/`. A `**` segment matches zero or more directories; as the last segment it matches everything below.
  - A trailing `/` matches only directories. A pattern that matches a directory owns everything below it (`/apps/github`, `**/logs`), except when it is anchored, has no trailing `/`, and its last segment is exactly `*`: `docs/*` owns only direct children, while `/a/*/` owns everything below each directory in `a`.
- **Limits** (initial values, adjustable with calibration data, all counted deterministically):

| Limit | When exceeded |
|---|---|
| 1,024 bytes per pattern | Uncertain line |
| 20,000 rules per tree | Whole file unanalyzed |
| 4,096 sensitive paths, over the union of both trees | Comparison incomplete (§4) |
| 100,000,000 matcher steps per tree; testing one rule against one path costs one step, plus one per iteration of the matcher's innermost loop | Comparison incomplete (§4) |

### 4. Fail-Closed Behavior
- **Uncertain lines:** if the effective file changed and either side has an uncertain line, C5 emits sticky **`SVK9002` at `medium`**. Certain lines are still compared, so an uncertain line cannot hide a weakening found elsewhere. Comparing only the uncertain lines is not enough: moving one below a certain rule can take over its paths.
- **Comparison incomplete** (a path or step limit exceeded): if the effective file changed, C5 emits `SVK9002` at `medium`, and still reports every path evaluated on both sides. If only `head` ran out of steps, it **also** emits `SVK5007` at `high`, so padding the file cannot hide a change.
- **Whole file unanalyzed** (unresolved location, unclear size, or too many rules) and changed: C5 emits `SVK9002` at `medium`. If `base` was analyzed and had owners, it **also** emits `SVK5007` at `high`, because the new state can be equivalent to deleting the file: a dangling symlink or an empty case variant leaves no owners at all. A repository whose `base` was already unanalyzable gets only the `medium` finding.
- **Unchanged input is silent.** This is a narrow exception, recorded in `AGENTS.md`, to its "unanalyzed never means unchanged" invariant: ownership depends only on the effective file, so the same object `Id`, mode, and location prove that nothing was weakened. Symlinks do not qualify, because their target can change; they count as changed unless the resolved target is also proven identical.
- `medium` is a deliberate choice. ADR-0008 §2 lists `CODEOWNERS` in Tier 1 for **budget priority**; that does not extend the `high` severity floor of ADR-0009 §4, whose list does not include it.
- C5 has its own read and parse budgets, separate for `base` and `head`, and memoizes failures by object `Id`. Sizes are measured before reading.

### 5. What Counts as Weakening
**Dilution counts:** because one approval is enough, *adding* `@attacker` next to `@org/security` weakens the rule. Adding owners to a rule that had none does not.

C5 compares **effective owners**: for each path in a fixed list, it finds the last matching rule in `base` and in `head` and compares the two owner sets. This catches edits, deletions, reordering, and new rules that take over older ones. The paths are evaluated in this order, so that a flood of rules or files in `head` cannot displace the ones that matter:

1. **Fixed sensitive paths:** the three `CODEOWNERS` locations, the actual path of the effective file in each tree, `synvak.toml`, and `.gitattributes`.
2. **Synthetic sensitive paths:** `.github/workflows/*.yml`, `.github/workflows/*.yaml`, `.github/actions/*/action.yml`, and one path per `paths` glob of the embedded database. They cover files that do not exist yet, so a PR cannot take over `/.vscode/` before a later one adds `tasks.json`.
3. **Witness paths:** one or two per `base` rule with owners, in file order. A witness stands for "the files this rule is about", and shows whether the rule still decides them.
4. **Sensitive files** in `base`, then those only in `head`, in byte order: every file under `.github/workflows/` or `.github/actions/`, or matching a `paths` glob of the database.

Synthetic and witness paths are built from a pattern by removing each `**/` and any leading `/`, and replacing each `*` and a final `**` with a **placeholder**: a byte that no certain pattern can contain (`0x01`), so only a wildcard matches it. With a readable name such as `synvak-probe`, a PR could add a rule for exactly that name and hide a takeover. A pattern ending in `/` gets the placeholder appended. Any other pattern gets two witnesses, the path itself and a placeholder below it, because it can name a file or a directory; a pattern that owns only direct children gets just the first.

| Change | Severity |
|---|---|
| **File:** `base` had a witness with owners, and in `head` no certain rule has an owner, or no such witness has one (deleted, emptied, comments only, a final `*` without owners, or too large to load) | `high` |
| **File:** `base` was analyzed and had owners, `head` is wholly unanalyzed or alone runs out of matcher steps (§4) | `high` |
| Sensitive path loses all its owners | `high` |
| Sensitive path: a `base` owner is replaced or removed | `medium` |
| Sensitive path: owners are only added to existing ones | `low` |
| Witness loses all its owners | `medium` |
| Witness: a `base` owner is missing because a different rule now decides it, although its old rule is still in `head` | `medium` |
| Witness: any other replaced, removed, or added owner | `low` |
| No path changes owners, such as after moving the file or editing comments | none |

- A sensitive file that exists only in `base` is graded as a witness: removing a workflow together with its rule, or renaming a directory, is not a `high` event.
- **One finding per pair** of deciding rules (`base` rule, `head` rule or none), at the highest severity of its paths. It points to the `head` rule, or to the `base` rule if no `head` rule decides. A **File** row produces a single finding on the file, without a line, and replaces the per-pair ones.
- Replacing **all** owners of a sensitive path stays `medium`: renaming a team is a common legitimate change, and offline it looks the same as a takeover or a misspelled owner.
- At most 100 `SVK5007` findings are kept, most severe first, then by path and line. Truncation is reported as one `SVK9002` at the highest dropped severity, but at least `medium`.

### 6. Noise Gate
Before `SVK5007` is registered, it is measured on real PRs that touch `CODEOWNERS`, including stale branches. Above 2% false positives at `high` or `critical` (ADR-0014), severities are lowered in that same PR. CI integrations should diff from the **merge base**, otherwise a stale branch looks like it reverts owners added to `main`.

## Alternatives Considered

- **Exact-case file names only:** Rejected. An empty `.github/codeowners` would disable every rule with no finding.
- **Parsing leniently, like `.gitignore`:** Rejected. A line that synvak accepts and GitHub skips hides a loss of owners.
- **`high` for every unanalyzed change:** Rejected. One odd line in a large file would be `high`, which would endanger the noise gate of ADR-0014.
- **Case-insensitive owners:** Rejected for now. GitHub accepted a case variant of a user name [O], but this is undocumented and was not tested for teams.
- **Comparing only rules with the same pattern:** Rejected. A new rule can take over a path without touching any existing line.
- **Evaluating owners for every path, not only sensitive ones:** Deferred to `v0.2.x`. It is more precise but costs `paths × rules` and needs an index.

## Consequences

- **Positive:** Detects ownership loss, dilution, and shadowing offline, without guessing about undocumented syntax.
- **Negative:**
  - An uncertain line or a full owner replacement is `medium`, so `--fail-on high` alone does not block it.
  - Outside sensitive paths, a rule that takes over only part of an existing one is not reported.
  - Synthetic paths are samples: a new rule for a specific file name that does not exist yet, such as `/.github/workflows/release.yml`, can be missed.
  - Renaming the directory of the only rule with owners is `high`, because offline it looks the same as removing the protection.
  - Files with several thousand rules can exhaust the step limit on both sides, and then get a `medium` finding on every edit.
  - In a file with uncertain lines, including non-ASCII patterns and escaped spaces, every edit produces a `medium` finding.
  - Owner case changes and email/user swaps produce extra findings.
  - synvak cannot know offline whether owners exist, have write access, or whether the repository requires code owner review.
  - Files moved out of an owned path are not detected.
  - Observed facts can become stale and must be rechecked when GitHub changes its documentation.
