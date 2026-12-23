# ADR-0016: `CODEOWNERS` Semantics and Weakening Detection (C5)

- **Status:** Accepted
- **Date:** 2026-12-22

## Context

`CODEOWNERS` decides who must approve a change. GitHub reads it from the **base** branch of a pull request, so a PR that weakens it still needs the old approvals; the damage comes **after** the merge, when a later PR touches a path that lost its owners. ADR-0014 schedules a semantic check for this (C5).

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
- **GitHub semantics only.** GitLab sections and per-section precedence are out of scope; a section header is an uncertain line (§3).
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
- A certain **pattern** uses printable ASCII only, without `\`, `[`, `]`, `?`, `#`, or a leading `!`. It has no empty, `.`, or `..` segment, `**` appears only as a whole segment, and a lone `/` and any pattern ending in `**/` are excluded.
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
| 100 owners per line | Uncertain line |
| 20,000 certain rule lines per tree, counted before reducing them | Whole file unanalyzed |
| 250,000,000 matcher steps per tree for §5 groups 1 to 3, and as many again for groups 4 to 6 | Comparison incomplete (§4) |

- Testing one rule against one path costs one step, plus one per iteration of the matcher's innermost loop. Rules are tested from last to first, stopping at the first match. Boundary tests pin the count, and a change to it is a behavior change.
- Each tree is evaluated until its own step limit, even if the other one has already run out, so the result does not depend on evaluation order.
- Owner sets are compared once per pair of deciding rules, not once per path.

### 4. Fail-Closed Behavior
- **Uncertain lines:** if the effective file changed and either side has an uncertain line, C5 emits sticky **`SVK9002` at `medium`**. Certain lines are still compared, so an uncertain line cannot hide a weakening found elsewhere. Comparing only the uncertain lines is not enough: moving one below a certain rule can take over its paths.
- **Comparison incomplete** (a step limit exceeded): if the effective file changed, C5 emits `SVK9002` at `medium`, and still reports every path evaluated on both sides. If `base` had owners, it **also** emits `SVK5007` at `high`, next to the other findings, in two cases, so that padding cannot hide or downgrade a change:
  - only `head` ran out in groups 1 to 3;
  - either tree ran out in groups 4 or 5, and `base` had not run out in groups 1 to 3. `head` chooses those paths, so it can exhaust both trees.
- **Whole file unanalyzed** (unresolved location, unclear size, or too many rules) and changed: C5 emits `SVK9002` at `medium`. If `base` was analyzed and had owners, it **also** emits `SVK5007` at `high`, because the new state can be equivalent to deleting the file: a dangling symlink or an empty case variant leaves no owners at all. A repository whose `base` was already unanalyzable gets only the `medium` finding.
- **Unchanged input is silent.** This is a narrow exception, recorded in `AGENTS.md`, to its "unanalyzed never means unchanged" invariant: ownership depends only on the effective file, so the same object `Id`, mode, and full path, compared byte for byte, prove that nothing was weakened. A rename that only changes case is a change: patterns are case-sensitive, so the renamed file can have other owners. For several case variants in one location, every matching entry must be identical. Symlinks do not qualify, because their target can change; they count as changed unless the resolved target is also proven identical.
- `medium` is a deliberate choice. ADR-0008 §2 lists `CODEOWNERS` in Tier 1 for **budget priority**; that does not extend the `high` severity floor of ADR-0009 §4, whose list does not include it.
- C5 has its own read and parse budgets, separate for `base` and `head`, and memoizes failures by object `Id`. Sizes are measured before reading.

### 5. What Counts as Weakening
**Dilution counts:** because one approval is enough, *adding* `@attacker` next to `@org/security` weakens the rule. Adding owners to a rule that had none does not.

C5 compares **effective owners**: for each path in a list, it finds the last matching rule in `base` and in `head` and compares the two owner sets. This catches edits, deletions, reordering, and new rules that take over older ones. A path without owners in `base` never produces a finding.

The list holds the **real files** of the repository, taken from the tree walk without reading blobs, plus a few made-up paths for files that do not exist yet. It is evaluated in this order, so that a flood of rules or files in `head` cannot displace the paths that matter. A path in several groups is evaluated once, in the first:

1. **Fixed and synthetic paths:**
   - Fixed: `synvak.toml`, `.gitattributes`, and each `CODEOWNERS` location, except those with lower precedence than the `head` effective file.
   - Synthetic: `.github/workflows/*.yml`, `.github/workflows/*.yaml`, `.github/actions/*/action.yml`, `.github/actions/*/action.yaml`, and one path per `paths` glob of the embedded database, plus a second one inside a placeholder directory if the glob starts with `**/`. With them, a PR cannot take over `/.vscode/` before a later one adds `tasks.json`.
2. **Files in both trees:** sensitive ones first, then the rest, each in byte order. A file is **sensitive** if it is under `.github/workflows/` or `.github/actions/`, or matches a `paths` glob of the database.
3. **`base` witnesses:** one or two paths per certain `base` rule with owners, in file order. A witness stands for "the files this rule is about", even if there are none now.
4. **Sensitive files only in `head`**, in byte order.
5. **`head` witnesses:** the same for every certain `head` rule, with or without owners.
6. **Other files only in `head`**, in byte order.

Files that exist only in `base` are not evaluated: nothing is left to protect.

**The effective file itself** is one extra comparison: the owners that `base` gives to its effective path against the owners that `head` gives to its own, graded as a sensitive path. `CODEOWNERS` locations with lower precedence than the `head` effective file, and anything below them, are left out of every group, because they have no effect while it exists. So moving the file from the root to `.github/` with the same owners is silent, while the opposite move is reported: an unowned `.github/CODEOWNERS` could be created later to replace the file in the root.

Synthetic and witness paths are built from a pattern by removing each `**/` and any leading `/`, and replacing each `*` and a final `**` with a **placeholder**: a byte that no certain pattern can contain (`0x01`), so only a wildcard matches it. With a readable name such as `synvak-probe`, a PR could add a rule for exactly that name and hide a takeover. A pattern ending in `/` gets the placeholder appended. Any other pattern gets two witnesses, the path itself and a placeholder below it, because it can name a file or a directory; a pattern that owns only direct children gets just the first. Every witness must match its own rule; this is a required property test.

**Grading depends on the path, not on the group that produced it.** A path is graded as **sensitive** if it is fixed or synthetic, or if it fits the description in group 2 and is a file in `head` or a `head` witness. Any other file is an **ordinary file**, and any other witness an **ordinary witness**.

| Change | Severity |
|---|---|
| **File:** `base` had a certain rule with owners, and `head` has none (deleted, emptied, comments only, or too large to load) | `high` |
| **File:** at least one file in both trees had owners in `base`, and in `head` none of those files has any (such as after a final `*` without owners) | `high` |
| **File:** `base` had an uncertain line containing `@`, and `head` has neither a certain rule with owners nor an uncertain line containing `@` | `high` |
| **Unanalyzed:** `base` was analyzed and had owners, and `head` is wholly unanalyzed or the comparison is incomplete because of `head` (§4) | `high` |
| Sensitive path loses all its owners | `high` |
| Sensitive path: a `base` owner is replaced or removed | `medium` |
| Sensitive path: owners are only added to existing ones | `low` |
| Ordinary file loses all its owners | `medium` |
| A `base` rule loses its files: it decided at least one file in both trees, and in `head` none of those files keeps any of its owners | `medium` |
| Ordinary file: any other replaced, removed, or added owner | `low` |
| Ordinary witness: any lost, replaced, or added owner | `low` |
| No path changes owners, such as after editing comments | none |

- The rows that depend on **all** files in both trees (the second **File** row and "loses its files") apply only if groups 1 to 3 were completed in both trees. Otherwise the incomplete comparison is already reported (§4).
- **One finding per pair** of deciding rules (`base` rule, `head` rule or none), at the highest severity of its paths. It points to the `head` rule, or to the `base` rule if no `head` rule decides, and its snippet is the `base` pattern, so that pairs sharing a `head` rule stay distinct. "Loses its files" raises every pair of that `base` rule that decides one of those files.
- A **File** row produces a single finding without a line, and replaces the per-pair ones. The **Unanalyzed** row also has no line, but replaces nothing. The path of both is the `head` effective file or unresolved entry (the first in byte order), or the `base` effective file if `head` has neither.
- Replacing **all** owners of a sensitive path stays `medium`: renaming a team is a common legitimate change, and offline it looks the same as a takeover or a misspelled owner.
- At most 100 `SVK5007` findings are kept, most severe first, then by path, line, and snippet. Truncation is reported as one `SVK9002` at the highest dropped severity, but at least `medium`.

### 6. Noise Gate
Before `SVK5007` is registered, it is measured on real PRs that touch `CODEOWNERS`, including stale branches. Above 2% false positives at `high` or `critical` (ADR-0014), severities are lowered in that same PR. CI integrations should diff from the **merge base**, otherwise a stale branch looks like it reverts owners added to `main`.

## Alternatives Considered

- **Exact-case file names only:** Rejected. An empty `.github/codeowners` would disable every rule with no finding.
- **Parsing leniently, like `.gitignore`:** Rejected. A line that synvak accepts and GitHub skips hides a loss of owners.
- **`high` for every unanalyzed change:** Rejected. One odd line in a large file would be `high`, which would endanger the noise gate of ADR-0014.
- **Case-insensitive owners:** Rejected for now. GitHub accepted a case variant of a user name [O], but this is undocumented and was not tested for teams.
- **Comparing only rules with the same pattern:** Rejected. A new rule can take over a path without touching any existing line.
- **Comparing only made-up sample paths, not real files:** Rejected. It was cheaper, but every version left gaps: changing `lib/` to `/lib/` removed the owners of every nested `lib` directory with no finding.

## Consequences

- **Positive:** Detects ownership loss, dilution, and shadowing offline, without guessing about undocumented syntax.
- **Negative:**
  - An uncertain line by itself, or a full owner replacement, is at most `medium`, so `--fail-on high` alone does not block it. If certain rules disappear because their lines became uncertain, the resulting loss is graded as any other and can be `high`.
  - Removing the rule for a sensitive file that is not in `head` is only `low`, unless a fixed or synthetic path also loses its owners. Deleting a workflow together with its rule is routine, and grading it `high` would be noise.
  - Files that do not exist yet are covered only by samples. A rule can take over future files without a finding, such as `/.github/workflows/r*` when no workflow starts with `r`. Outside sensitive paths, a sampled loss is only `low`.
  - A new rule that gives **part** of another rule's files to a different owner is only `low` outside sensitive paths, even when that part is most of the repository.
  - Removing the rule for a database path, such as `.vscode/tasks.json`, is `high` even if the file is removed too, because a later PR could add it back without review.
  - Narrowing a broad rule to one directory, such as `*.py` to `/api/`, is `high` if it leaves a synthetic path without owners, here a `conftest.py` in the root, even if no such file exists.
  - If `base` reaches `CODEOWNERS` through a symlink, emptying or deleting it is only `medium`.
  - Cost grows with `files × rules`. Large monorepos with hundreds of rules can exhaust the step limit on both sides, and then get a `medium` finding on every edit. Just below the limit, one added rule can exhaust it in `head` alone, which is `high`.
  - In a file with uncertain lines, including non-ASCII patterns and escaped spaces, every edit produces a `medium` finding.
  - Owner case changes and email/user swaps produce extra findings.
  - synvak cannot know offline whether owners exist, have write access, or whether the repository requires code owner review.
  - Files moved out of an owned path are not detected.
  - Observed facts can become stale and must be rechecked when GitHub changes its documentation.
