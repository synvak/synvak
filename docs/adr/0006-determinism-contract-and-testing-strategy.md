# ADR-0006: Determinism Contract and Testing Strategy

- **Status:** Accepted (Amended 2026-12-22)
- **Date:** 2026-12-03

## Context

`synvak`'s core guarantee is strict bit-for-bit determinism across operating systems (Linux, macOS, Windows), CPU architectures (x86_64, ARM64), thread counts, locales, and timezones, combined with fail-closed behavior on hostile or truncated inputs and anti-cheating safeguards so AI agents cannot silently weaken tests.

## Decision

### 1. Formal Determinism Contract
For a given `synvak` version, canonical output (`json`, `sarif`, and `text --color=never`) is a pure function:
`report_bytes = f(base_tree, head_tree, synvak_version, db_sha256, base_config, ref_time)`
producing **100% identical bytes** across Linux, macOS, and Windows. Host-environment diagnostics that are not inputs of `f` (e.g., local `.git/config` hazards, ADR-0007) go only to `stderr` and are never part of the canonical report bytes.

### 2. Compiler-Enforced & Structural Guarantees (Zero Runtime Bloat)
1. **No unsafe code:** `#![forbid(unsafe_code)]` across `synvak-db`, `synvak-core`, and `synvak-cli`.
2. **No ambient randomness or wall-clock time in `synvak-core` / `synvak-db`:** `clippy.toml` forbids `std::collections::HashMap`, `HashSet`, `SystemTime::now()`, and `Instant::now()`. Use `BTreeMap`/`BTreeSet` and deterministic work budgets (max bytes, max nesting depth, max AST nodes, max symlink hops) — never wall-clock timeouts.
3. **No floats in core/schema:** Zero `f32`/`f64` in `synvak-core` and `synvak-db` (use fixed-point integers if ratios are ever needed). Fixed-width integers (`u32`, `u64`) and explicit little-endian (`to_le_bytes()`) in all fingerprints/hashes — never `usize` or `to_ne_bytes()`.
4. **Make illegal states unrepresentable:**
   - `RepoPath`: raw POSIX-separated relative bytes (`Vec<u8>`, never host `PathBuf`, never lossy `String` keys in maps).
   - `BaseConfig` vs `HeadConfig`: distinct types so head/untrusted repo config can never be applied in `diff` or `audit` (ERR-1 / X21).
   - `EscapedText`: renderers only accept escaped text (X20).
5. **Deterministic parallelism & total ordering:**
   - Any global execution budget is computed sequentially on the `RepoPath`-sorted file list *before* spawning worker threads; per-file limits are local and independent.
   - `Finding` implements a strict total `Ord` across all discriminating fields with exact deduplication (ties are impossible).
   - Iterative (heap-backed) traversal for trees/symlinks/graphs with explicit low limits (`MAX_NESTING_DEPTH = 64`, `MAX_SYMLINK_HOPS = 16`) so Windows' 1 MB default stack never overflows before limits trigger.
6. **Isolated git & structured errors:**
   - Ignore system, user, and environment git config and never follow config includes (`gix` isolated mode); the repository's own config is read only for its format and object hash. Any future `git` CLI fallback uses the single hardened invocation defined in ADR-0007.
   - Never embed raw OS/crate `err.to_string()` in findings; map to deterministic `synvak` error enums.
   - Rename detection disabled (exact OID equality only); `TZ` ignored (UTC ISO-8601); no host absolute paths in output.

### 3. Testing & Verification Strategy
1. **Seven algebraic properties (`proptest` in PR CI):**
   - Identity: `diff(T, T) == ∅`.
   - Unification: `audit(T) == diff(∅, T)` (identical bytes).
   - Input permutation invariance: `f(perm(X)) == f(X)`.
   - Thread commutativity: `f(X, threads=1) == f(X, threads=N)`.
   - Canonicalization idempotency: `canon(canon(x)) == canon(x)`.
   - Fail-closed monotonicity: corrupting/truncating a valid exec-config always produces `>= 1` finding.
   - Ignore antisymmetry (with D1): removing exclusion rules can only shrink the ignored canary set.
2. **Cross-OS & environment determinism matrix (CI):**
   - Run on Linux (x86_64), macOS (arm64), Windows (x86_64): verify `1 vs N` threads, hostile env permutations (`TZ`, `LC_ALL=tr_TR.UTF-8`, different `cwd`), and assert **identical SHA-256** of JSON/SARIF outputs across all 3 OSes.
   - Differential backend test (`gix` vs `git` CLI): required only if the CLI fallback is ever introduced (ADR-0002). From v0.1, a test asserts SHA-256 repositories are rejected fail-closed.
3. **Golden files, incident corpus & differential ignore tests:**
   - Inert incident fixtures (Contagious Interview, TasksJacker, PolinRider, Shai-Hulud, CVE-2025-59536, xz-utils test binaries).
   - Differential tests (with D1) against real `git check-ignore`, `moby/patternmatcher`, and `npm pack --dry-run`.
4. **Fuzzing & optional bounded model checking:**
   - `proptest` on PRs + weekly `cargo-fuzz` on hostile parsers (JSONC, YAML, TOML, lockfiles, ignore, Unicode). **(2026-12-22 amendment):** the weekly job starts with the existing property tests and many more cases, which needs no new dependency; `cargo-fuzz` follows only if a maintainer approves its crate (ADR-0007).
   - Optional weekly **Kani** verification (only if users ask, ADR-0014) strictly scoped to the 3 smallest pure security kernels (≤ 100 LOC: X20 escaper, X6 symlink loop detector, closed DB glob matcher).

### 4. Anti-Cheating Safeguards (AI Agents)
- CI rejects `clippy::unwrap_used` in production code. Review rejects any new `#[ignore]` without a linked tracking issue until CI does it (roadmap step 0.3-A2).
- Dogfooding: `synvak diff` runs in `synvak`'s own CI on every PR with a pinned, checksum-verified release binary, never one built from the PR. **(2026-12-22 amendment):** C1 and C2 left the roadmap (ADR-0014), so weakened tests are caught by review, not by `synvak`.
- Any PR modifying `tests/` or golden files requires explicit human review (`CODEOWNERS` approval becomes a required check once there are ≥ 2 maintainers, ADR-0010).

## Alternatives Considered

- **Wall-clock timeouts for parser DoS protection:** Rejected because slow vs fast hardware would emit different outputs for the same input.
- **Full formal verification (Coq/Lean/Verus) of the entire engine:** Rejected as massive overengineering incompatible with incremental PRs ≤ 500 lines.

## Consequences

- **Positive:** Bit-for-bit reproducible reports across platforms, threads, and environments; entire bug classes eliminated at compile time; hostile parsers continuously stressed; strong guardrails against test weakening.
- **Negative:** Slightly stricter coding discipline in `synvak-core` (`BTreeMap`, no floats, structured error enums, iterative graph traversal); CI matrix across 3 OSes increases CI minutes slightly.
