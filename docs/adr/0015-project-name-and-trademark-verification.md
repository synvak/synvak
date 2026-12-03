# ADR-0015: Project Name (`synvak`) and Pre-Publication Clearance

- **Status:** Accepted
- **Date:** 2026-12-04

## Context

`synvak` (from Norse *Syn*, guardian of the hall doors, + *vaka*/*vakt*, watch/guard) was chosen in Phase 0. Before creating public namespaces and publishing releases, we verified live availability across registries, domains, GitHub, and trademark search portals on 2026-12-04.

## Decision

1. **Retain `synvak` as the official project, CLI binary, crate, and open database name.**
2. **Verified availability (2026-12-04):**
   - `github.com/synvak` (user/org): **available** (`HTTP 404`).
   - `crates.io/crates/synvak` and `npmjs.com/package/synvak`: **available** (`HTTP 404`).
   - `synvak.dev` and `synvak.org`: **available** (RDAP `HTTP 404`).
   - `synvak.com`: **taken** (registered `2026-01-01` via Hostinger, expires `2027-01-01`, currently on `dns-parking.com` / offline; previously indexed as a video/collaboration landing page — unrelated category).
   - Web trademark queries returned no active marks for `synvak`.
3. **Mandatory pre-publication gate:** Before publishing public releases or registering commercial domains, complete a quick manual clearance check in official trademark portals (**EUIPO TMview**, **USPTO Trademark Search**, **WIPO Global Brand Database**) for **Class 9 (software)** and **Class 42 (computer security)**, and reserve the GitHub namespace (`synvak` repo / org) promptly to prevent squatting.

## Alternatives Considered

- **Switching to `heimvak`:** Available across GitHub, `crates.io`, `.dev`, and `.com`, but the maintainer prefers `synvak` given that `synvak.dev`, `synvak.org`, `github.com/synvak`, and `crates.io` are all free and `synvak.com` is in an unrelated category and parked/offline.

## Consequences

- **Positive:** Strong, memorable, domain-fitting brand with free GitHub, `crates.io`, `.dev`, and `.org` namespaces.
- **Negative:** `synvak.com` is not owned by the project (use `synvak.dev` / `synvak.org` and GitHub as official canonical links so users are never confused); manual EUIPO/USPTO/WIPO Class 9 & 42 verification remains a one-time checklist item for the maintainer.
