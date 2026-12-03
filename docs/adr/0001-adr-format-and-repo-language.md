# ADR-0001: ADR Format and Repository Language

- **Status:** Accepted
- **Date:** 2026-12-03

## Context

`synvak` is an open-source, offline, deterministic security CLI and open database of auto-executing repository files aimed at long-term international adoption (5–15 years). We need a lightweight, consistent way to record architectural decisions so both human contributors and AI agents can understand *why* choices were made, and a clear language policy that minimizes maintenance overhead and keeps PRs small (≤ 500 lines).

## Decision

1. **ADR format and location:** Use lightweight MADR files in `docs/adr/NNNN-kebab-case-title.md` with five mandatory sections: *Status*, *Context*, *Decision*, *Alternatives Considered*, and *Consequences*. Add a `docs/adr/README.md` index once the directory grows past ~10 ADRs.
2. **Public repository language:** All public artifacts — source code, comments, commit messages, ADRs, documentation, and the auto-execution database — are written in **English**.

## Alternatives Considered

- **Full MADR template:** Rejected to avoid boilerplate and unnecessary sections (overengineering).
- **Multilingual public ADRs (e.g., `docs/adr/` + translated mirrors):** Rejected because maintaining multiple public copies doubles PR line counts, risks drift between versions, and adds friction for contributors.
- **Non-English public repository:** Rejected because it restricts international community adoption and contributions to the open database.

## Consequences

- **Positive:** Single source of truth in English; external contributors face no translation barrier; ADRs remain short, scannable, and agent-friendly.
- **Negative:** Contributors who prefer another native language must still author public documentation in English.
