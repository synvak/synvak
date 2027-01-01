# Quality campaign 2 (2027-01-01)

Second exhaustive measurement round on `feat/benchmark-suite`: the full
performance matrix in `diff` mode for the first time, an A/B comparison
rebuilt without the toolchain confound, an A/A control that measures the
harness's own noise floor, and — for the first time — the real-PR noise
gate on the pinned 20-repository corpus that the first campaign could
not run. The tools-data inventory gathered in the same campaign is
[tools-coverage.md](tools-coverage.md); the first campaign's numbers are
in [quality-campaign.md](quality-campaign.md).

## Environment

- Linux x86_64 (CachyOS, kernel 7.4, glibc 2.44), 16 CPUs, Python 3.14,
  `TZ=UTC`, `LC_ALL=C`, `GIT_*` scrubbed; one quiet machine, no other
  load during measurement.
- Candidate: branch `feat/benchmark-suite` @ `d5dfc87`, release build,
  SHA-256 `8d36be35…`, 2,689,400 bytes. The branch adds no Rust code
  over `origin/main` (verified: empty `git diff origin/main -- crates/`).
- Baselines: `v0.2.1` built from the tag with the same local toolchain
  (glibc, SHA-256 `a921d2a8…`) and the published `v0.2.1` musl release
  asset.
- Harness: `scripts/bench.py`, 1 warmup + 20 measured runs, seed 42,
  `--exact-rss` (C launcher), per-run process-group timeout 300 s.
  Reports: 18 JSON files under a scratch directory, summarized here.

## What this campaign changed first

Commit `e14eade` (round-1 improvements, RED→GREEN, 44 bench + 7
synthetic + 30 noise-gate tests green):

- `bench.py` stdout now reports per-label `findings_total`,
  `incomplete_svk9`, `files_scanned`, `files_skipped`,
  `deterministic_output`, so a fail-closed regression cannot hide
  behind timings in the weekly job summary. The JSON schema is
  unchanged.
- `test_bench.py` gained end-to-end CLI tests: interleaved A/B,
  `--fail-on-budget` exit codes, the stdout summary, and the blob-bomb
  scenario (all five synthetic scenarios are now covered end-to-end).
- The weekly job now also runs `catalog-heavy`, `padding`, `symlink`,
  and `blob-bomb` in `diff` mode, and passes the ADR-0008 §1 wall
  ceilings (audit 10,000 ms, diff 2,000 ms) next to the RSS ceilings.
  It still blocks no PR.

Commit `d5dfc87` adds the exhaustive tools-data analysis
([tools-coverage.md](tools-coverage.md)).

## Performance matrix (exact RSS, 20 runs)

| Scenario (10k files) | Mode | wall median (MAD) | wall p95 | RSS median | findings (SVK9xxx) |
| --- | --- | --- | --- | --- | --- |
| uniform | audit | 20.942 ms (0.23) | 22.107 ms | 10,850 KiB | 5 (0) |
| uniform | diff | 39.067 ms (0.74) | 40.629 ms | 14,340 KiB | 1 (0) |
| catalog-heavy | audit | 45.870 ms (0.57) | 47.139 ms | 12,438 KiB | 5,001 (1) |
| catalog-heavy | diff | 78.341 ms (0.58) | 81.605 ms | 20,016 KiB | 1 (1) |
| padding | audit | 16.266 ms (0.24) | 17.148 ms | 9,814 KiB | 3 (0) |
| padding | diff | 30.058 ms (0.74) | 55.123 ms | 12,898 KiB | 1 (0) |
| symlink | audit | 21.139 ms (0.51) | 23.392 ms | 10,888 KiB | 6 (0) |
| symlink | diff | 39.536 ms (0.72) | 41.264 ms | 14,310 KiB | 1 (0) |
| blob-bomb | audit | 20.465 ms (0.49) | 21.765 ms | 10,872 KiB | 2 (2) |
| blob-bomb | diff | 37.954 ms (0.75) | 41.045 ms | 14,284 KiB | 2 (2) |

`diff` was previously unmeasured for the pathological scenarios. It
exercises the sticky fail-closed path: `catalog-heavy` keeps its
`SVK9002` in `diff` (budget exceeded stays "unknown", never
"unchanged") and `blob-bomb` keeps both `SVK9002` findings. Tukey
outliers were flagged, never dropped; `padding` diff run 78 ms max was
the only visible spike. All outputs were byte-identical across all 20
repetitions of every run (`deterministic_output=true` everywhere).

## 100k budgets (enforced with `--fail-on-budget`, exit 0)

| Mode | wall median | p95 | RSS median | Budget (ADR-0008 §1) | Verdict |
| --- | --- | --- | --- | --- | --- |
| audit | 197.182 ms | 225.939 ms | 66,070 KiB (64.5 MiB) | ≤ 10,000 ms, ≤ 256 MiB | PASS |
| diff | 403.534 ms | 476.382 ms | 100,130 KiB (97.8 MiB) | ≤ 2,000 ms, ≤ 384 MiB | PASS |

Self-audit of this repository: audit median 5.714 ms, 254 files, one
expected `medium` finding (`pkg.cargo.build-script`, our own
`build.rs`).

## A/B against v0.2.1 (interleaved, exact RSS, 20 runs)

| Comparison | Mode | wall delta (median) | RSS delta (median) |
| --- | --- | --- | --- |
| same toolchain (glibc vs glibc) | audit | −7.42% | −38.80% |
| same toolchain (glibc vs glibc) | diff | −7.42% | −45.45% |
| published musl asset | audit | −50.01% | −41.76% |
| published musl asset | diff | −51.04% | −48.46% |

The same-toolchain rows are the honest comparison and the reason this
campaign rebuilt the baseline from the tag: the musl-vs-glibc rows mix
toolchain effects into the wall time (the first campaign recorded this
caveat; it is now demonstrated — same code, same machine, and
toolchain choice alone accounts for roughly a 2× wall difference in the
baseline: 209.6 ms glibc vs 387.7 ms musl for v0.2.1 audit).

A/A control (the candidate binary raced against itself, same
interleaving): audit wall +0.34% / RSS +0.19%, diff wall −0.35% / RSS
+1.22%. The harness's own comparison noise floor is therefore ≈ ±1.2%,
well under the −7.4% wall and −39/−45% RSS deltas measured against
v0.2.1: those improvements are real, not measurement noise.

Attribution: the branch carries no Rust changes over `origin/main`, so
the deltas measure `main` since `v0.2.1` — primarily the `0.2-D1`
DbLookup-everywhere refactor (#131) for wall time and memory — not the
benchmark scripts themselves. No per-commit attribution was performed.

Output determinism across builds: the glibc and musl builds of `v0.2.1`
produced byte-identical stdout (same SHA-256) on the same repository,
while the candidate's output differs from both in exactly one line,
`db_sha256`, because `main` merged two database PRs after the tag
(#133 Claude Code launcher keys, #135 `agent_instruction` effect and
Cursor project rules). Finding counts are identical (5 audit, 1 diff).

## Quality gates

| Gate | Result | Latency (p50 / max) |
| --- | --- | --- |
| Fixture recall | PASS: 89/89 positives, 46/46 negatives clean, 31 entries | 2.69 ms / 3.81 ms |
| Incident corpus | PASS: 25/25 incidents, 3/3 benign controls clean | 2.96 ms / 3.64 ms |
| Real-PR noise gate (pinned 100 PRs, 20 repos) | PASS: 1/100 flagged high/critical (1.00% ≤ 2%), 0 errors | 6.0 ms / 39.1 ms (p95 27.53 ms, none ≥ 200 ms) |

The real-PR gate is the pillar the first campaign could not run
(~700 MiB clone cache). It now has a baseline: 1 flagged PR of 100,
Wilson 95% interval [0.18%, 5.45%]. Triage: the flagged change is
`zod` `a68a1aee..03e2223`, whose `.devcontainer/devcontainer.json`
adds a `postCreateCommand` running a remote `curl … | bash` installer —
a genuine launcher, so this is a true positive, not noise. That leaves
no noise in this small corpus, which was already used for an earlier
calibration. It does not hold in general: the
[held-out calibration](heldout-report.md) found 11 alerts in 300 changes
of other repositories, almost all from one broken test file, and led to
a fix.

Honesty about n: 100 PRs cannot certify a ≤2% false-positive rate
(a 0/100 result still leaves a 3.7% upper bound; certifying ≤2% at 95%
confidence needs n ≥ 189 benign cases with zero flags). The corpus is
a regression signal with intervals, exactly as
[benchmark-design.md](benchmark-design.md) prescribes.

Deterministic work counters (`cargo test -p synvak-core --test
dos_budgets`): 15/15 PASS — blob probes, reads/bytes, projection
visits, memoized budget-exceeded outcomes all stay within their
step/byte ceilings.

## Tools data (details in [tools-coverage.md](tools-coverage.md))

31 active entries (30 `direct_execution`, 1 `agent_instruction`), 18
tools, 35 tool references; gates: none 13, trust 14, prompt 4, opt_in 4.
Derived severity: critical 3, high 17, medium 9, low 2. Every entry has
a fixture directory (135 cases: 89 match, 46 no_match); 28 incident
cases; stale entries 0 of 31. Coverage gaps worth future incidents:
18 of 31 entries have no incident case, and 12 of 18 tools are
referenced by exactly one entry.

## Limitations

- One machine, one run; timings are comparable only within this
  campaign. The weekly job owns the trend.
- The weekly workflow's new diff-mode runs have not executed on a real
  GitHub runner (local profile only), and the harness remains
  Linux/macOS only (Windows exits 2 by design).
- 100 benign PRs cannot certify the ≤2% noise bound; see above.
- The clone cache (~700 MiB) makes the real-PR gate the most expensive
  pillar; it is weekly-manual material, not per-PR material.

## Sources

- Raw JSON reports: 18 files (matrix, 100k budgets, A/B same-toolchain
  and musl, A/A control, self-audit) plus the two noise-gate JSON
  reports; preserved with this campaign's scratch directory.
- ADR-0008 §1 budgets; [benchmark-design.md](benchmark-design.md)
  (method, A/A control added there in the same campaign); ADR-0014 §2
  gates; `docs/calibration/v0.2.0-oss-manifest.json` (pinned corpus).
- Interleaving: randomized multiple interleaved trials (SPEC/ICPE
  2017); A/A control practice per paired-A/B benchmarking literature.
