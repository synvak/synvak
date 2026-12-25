# ADR-0018: Detection Quality Bar

- **Status:** Accepted (Amended 2026-12-24)
- **Date:** 2026-12-22

## Context

On 2026-12-22 the whole project was compared with the tools it describes. The same few causes explained most of what was missing:

- Entries covered the common case only. npm also runs the install scripts of every workspace, but only the root `package.json` was matched. One listed VS Code setting cannot be set from inside a repository at all.
- Real campaigns were published and their files were not in the database months later.
- Some ADRs promised checks that nobody had built.

Each one is cheap to prevent while writing the change and slow to find afterwards. This record is the checklist that prevents them.

## Decision

### 1. Database Entries
A PR that adds or changes an entry answers these questions, from the tool's own documentation or source code:

1. **Version:** which version of the tool was checked?
2. **Location:** does the tool read the file only at the root, or also in nested folders or packages?
3. **Shape:** which forms can the value take (string, array, object, per-platform override)?
4. **Scope:** does the setting work from inside a repository? Settings that only work in the user's own configuration are not listed.
5. **Gate:** what does the tool ask before running it? If another documented mode asks less, such as a non-interactive one, `detection_notes` says so.
6. **Scripts:** which fields can point to another file? All of them, in every form of question 3, go in `script_ref_fields`.

Fixtures cover one matching and one non-matching case for each location and each shape.

### 2. Real Attacks Come First
- When a primary source documents a campaign that writes files into repositories, its layout goes into `docs/calibration/incidents.toml` with inert content. The PR that adds an entry adds the case first and shows that it fails without the entry.
- Work on a published campaign goes before new kinds of analysis.

### 3. Limits and Cost
- Every limit is tested with the most expensive input it still accepts, not only with the first input it rejects. The test counts steps or bytes and never measures seconds (ADR-0006).
- Work done for each path must not grow with the number of entries or globs. Use a lookup.
- A PR that adds a limit, or work for each path, states its worst case in steps and bytes.

### 4. New Analyzers and Parsers
- Before the code: the rules being modeled, what an attacker would try, and the limits, in an ADR or in the PR.
- When the real tool can run in development (`git`, `npm`), a test compares synvak with it. The engine itself never runs external tools.
- Someone who has not seen the author's reasoning tries to break it. Every confirmed break becomes a test that fails on the old code.
- Noise is measured before the signal is released (ADR-0014 §2).

### 5. One Source for Each Fact
- Documentation in the present tense describes what `main` does today. Anything else goes in [`docs/roadmap.md`](../roadmap.md).
- Hidden-character ranges belong in one table, shared by the database check and `EscapedText`, with a test that walks every Unicode code point (roadmap step 0.2-D2).
- Signal IDs belong in a test that only accepts additions (ADR-0009 §1, same step).
- A PR that changes a limit, command, path, or ID named in an ADR amends that ADR in the same PR.

### 6. Keeping Entries True
Before each `0.x.0` release, every entry whose latest `checked_at` is more than 180 days old is checked against its tool again. **(2026-12-24 amendment):** `python3 scripts/list-stale-entries.py` lists them, of every `status`, without using the network.

## Alternatives Considered

- **Spreading these rules over ADR-0005, 0006, 0008, and 0013:** Rejected because a contributor would have to find four places to know when a detection is finished.
- **Checking evidence URLs in CI:** Rejected because pull-request CI stays offline (ADR-0005), and a page that still loads can still have changed.

## Consequences

- **Positive:** Gaps are found while writing the entry, limits are known to be affordable, and the documentation can be trusted.
- **Negative:** Each entry takes longer. That is acceptable: a wrong entry misleads everyone who reuses the database.
