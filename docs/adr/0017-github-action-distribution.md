# ADR-0017: GitHub Action Distribution and Trust Model

- **Status:** Accepted
- **Date:** 2026-12-22

## Context

Most people will meet `synvak` inside a pull request, so `v0.3.0` ships a GitHub Action (ADR-0014). An Action runs in other people's CI, and they inherit every weakness in how it is published:

- In March 2026, attackers with stolen credentials repointed 76 of the 77 tags of `aquasecurity/trivy-action` at code that stole secrets ([GHSA-69fq-xp46-6x23](https://github.com/advisories/GHSA-69fq-xp46-6x23)). The tag that survived was an immutable release.
- In March 2025, the tags of `tj-actions/changed-files` were repointed at a malicious commit ([CVE-2025-30066](https://github.com/advisories/GHSA-mrrh-fwg8-r2c3)).

Both attacks worked because users trusted a tag that could move.

## Decision

### 1. Where It Lives
- A separate public repository, `synvak/synvak-action`, holding one composite action with `action.yml` at its root, as the GitHub Marketplace requires.
- It follows the same rules as this repository: squash merges, no AI attribution, third-party actions pinned to full commit SHAs.

### 2. Versions Never Move
- Exact `vX.Y.Z` tags only, published as immutable releases and protected by a tag ruleset. There is **no** moving `v1` or `v1.2` tag.
- The documentation tells users to pin the full commit SHA and let Dependabot propose updates.

### 3. Which Binary It Runs
- The Action downloads `synvak` only from this project's GitHub Releases and checks it against a SHA-256 file committed in the Action repository, one file per supported `synvak` version.
- A version without a checksum file is refused before anything is downloaded. `latest` is not accepted; the default version is fixed inside each Action release.
- The verified binary runs by absolute path from a new temporary directory. A `synvak` already on `PATH` is never used.
- A failed or partial download fails the job. The Action never passes without having analyzed.

### 4. What It Compares
- **Files:** the **merge base** of the base and head commits against the head commit. Comparing with the tip of the base branch would blame a stale branch for changes made on `main`.
- **Policy:** `synvak.toml` and the date used for `expires` come from the **tip of the base branch** (`--policy-from`). The author of a pull request chooses where the branch starts, so a policy read from the merge base could bring back an exception that `main` has already removed.
- Both commits come from the event, never from what the folder has checked out. A folder that is really another repository fails instead of passing.
- Missing history is fetched. If the merge base still cannot be found, or there is more than one, the job fails and says how to fix it.
- The events are `pull_request` and `merge_group`, because a merge queue does not merge when a required check is missing. Any other event is refused with a clear message.

### 5. Permissions
- The Action needs `contents: read` and nothing else. An action cannot limit its own token, so every example in the documentation sets that permission in the job. The optional SARIF upload is the only exception: it needs `security-events: write`.
- It uses no secrets, and it refuses `pull_request_target` and `workflow_run`.

The documentation explains two limits that no Action can remove:
- On `pull_request`, the workflow file itself comes from the pull request. A PR can delete the step that runs `synvak`, or replace it and keep the name of the job, so a required check alone does not prove that `synvak` ran. Changes to `.github/` need a human review.
- A step that runs code from the pull request can change the environment of the steps after it. `synvak` must run right after the checkout.

### 6. Inputs and Output
- Inputs are `version`, `fail-on`, and `working-directory` (where the repository was checked out: relative, without `..`). Each one is validated and reaches the script through `env:`, never through `${{ }}` inside `run:`.
- `fail-on` is empty by default and is then not passed to the CLI, so `fail_on` in `synvak.toml` applies. Passing `none` would override it.
- The Markdown report is appended to the step summary, also when `synvak` exits with `1`, and the exit code is kept. The Action never comments on pull requests.

### 7. Release Cycle
- A `synvak` release is followed by a PR in the Action repository that adds its checksum file and moves the default version, then by a new Action release.
- A vulnerable `synvak` version is withdrawn by deleting its checksum file in a new Action release. Older pinned Action versions keep accepting it; the advisory must say so.

## Alternatives Considered

- **An `action.yml` in this repository:** Rejected because every Action fix would need a `synvak` release and the other way round.
- **A moving `v1` tag:** Rejected. It is convenient, and it is exactly what the two incidents above abused.
- **Docker action:** Rejected because it runs only on Linux.
- **JavaScript action:** Rejected because it would bring an npm dependency tree into a supply-chain tool.
- **`action.yml` input for the policy revision:** Rejected because a wrong value would silently weaken the check. The Action always uses the base branch.
- **Comments on the pull request:** Rejected because they need write permissions, which fork pull requests do not get.

## Consequences

- **Positive:** A stolen token cannot change what a pinned user already runs, and a malicious `synvak` release does not reach users without a reviewed checksum.
- **Negative:** Each `synvak` release needs a second, small release. Users who want updates need Dependabot or a manual bump.
