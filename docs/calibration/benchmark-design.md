# Benchmark design

How `synvak` measures performance and detection quality, why it measures
those things and not others, and what the numbers may and may not claim.
The harness is `scripts/bench.py` (Python standard library only, no new
crates); the weekly job is `.github/workflows/benchmark.yml` (roadmap
0.3-A3, benchmark part). Budgets themselves live in
[ADR-0008](../adr/0008-performance-budgets-and-benchmarks.md); limits are
priced in steps or bytes, never seconds, in tests
([ADR-0018](../adr/0018-detection-quality-bar.md) §3).

## Four pillars, never conflated

1. **Detection quality** (CI-blocking, deterministic): fixture recall and
   incident corpus at 100%, noise gate at ≤2% high/critical flagged rate —
   `scripts/noise-gate.py`. Rates now carry Wilson 95% intervals, overall
   and per `db_entry_id` (counting flagged *cases*, not findings), so a
   small sample cannot silently certify a bound it cannot prove.
2. **Deterministic work counters** (CI-blocking, in-process): blob probes,
   reads and bytes, projection visits — counted in Rust tests
   (`dos_budgets.rs`), never wall-clock. These are the primary regression
   signal, in the spirit of rustc-perf preferring `instructions:u` as its
   least-variable metric.
3. **Macro benchmarks** (informational): `scripts/bench.py` end-to-end on
   synthetic repositories — median and p95 wall time, user/system time,
   child peak RSS (reported RSS is max(child, harness at fork); values at
   or below the harness floor are upper bounds).
4. **Memory**: peak RSS of the child process via `wait4`/`getrusage`
   (`ru_maxrss`, KiB on Linux, converted from bytes on macOS). `wait4`
   reports `max(child peak, harness RSS at fork)`, so each run records
   `rss_floor_kib` and `rss_exact`; values at or near the floor (within
   a 10% margin, covering Popen's own allocations after the floor is
   sampled) are upper
   bounds, not exact child peaks. It is the maximum of any single process,
   not a concurrent-tree sum, and can miss short spikes; heap profilers
   (heaptrack/dhat) rank allocations but distort absolute numbers, so they
   are not used for budgets.

Wall-clock deltas on shared CI runners are **never gated**: measured
coefficient of variation on GitHub-hosted runners is ~2.7% (CodSpeed,
2025), so even a 5% gate false-positives ~6% of the time, and classic
cloud measurements show far worse tails. ADR-0008 §3 already says this;
the weekly job therefore blocks no PR and a human triages its report
(the rustc-perf model: label, eyeball, decide), while absolute ceilings
from ADR-0008 §1 can be enforced locally with `--fail-on-budget`.

## Harness method

- Warmup run(s) discarded, then ≥7 measured repetitions (hyperfine and
  Criterion both warm up; ripgrep's `benchsuite` is the stdlib precedent
  for this shape of harness).
- Report median, MAD, p95, min/max; Tukey 1.5×IQR outliers are flagged as
  warnings, never silently dropped (Criterion). p95 is nearest-rank: it
  equals the maximum until 20+ runs; the weekly job defaults to 20 runs
  (p95 = 19th of 20), still near-max — treat it as such, not a stable
  tail estimate.
- A/B comparisons against a previous release binary interleave the two
  binaries per round in seeded order (randomized multiple interleaved
  trials, SPEC/ICPE 2017), so periodic interference hits both equally.
  Prefer a baseline rebuilt from the release tag with the same local
  toolchain as the candidate: a published musl asset raced against a
  glibc candidate mixes toolchain effects into wall time (measured
  2027-01-01: the same v0.2.1 code ran ~2x slower wall as musl than as
  glibc on the same machine). Validate the comparison machinery with
  an A/A control run (the candidate binary raced against itself): the
  measured noise floor was ~±1.2% on medians (20 runs, exact RSS), so
  A/B deltas below that floor are noise, and larger deltas are real.
- Every run records the binary's SHA-256 and size, the SHA-256 of stdout,
  and whether output was byte-identical across repetitions.
- Findings are counted by `signal_id` + `db_entry_id`; `SVK9xxx`
  incomplete-analysis findings are counted separately so fail-closed
  behaviour can never inflate detections (Nyx scoring rules).
- Child environment is pinned (`TZ=UTC`, `LC_ALL=C`, `GIT_*` scrubbed).
- `--exact-rss` compiles a tiny C launcher (cc/gcc/clang) that forks the
  target, so reported peak RSS is the target's own plus ~2 MiB instead
  of the Python harness floor (~20+ MiB); the weekly job uses it. Without
  it, `rss_exact` flags only values clearly above the harness floor.
- Each run has a hard timeout (`--timeout-seconds`, default 300): on
  expiry the child's whole process group is killed, so grandchildren
  of wrapper scripts do not survive.
- The harness needs a Unix-like platform with `os.wait4` (Linux/macOS);
  on Windows it exits with an explicit error instead of measuring.

## Scenarios

`scripts/make-synthetic-repo.py` builds deterministic, never-checked-out
repositories at any `--files` count:

| Scenario | Stresses |
|---|---|
| `uniform` (default) | tree walk + lookup at 10k/100k (ADR-0008 §1 budgets) |
| `catalog-heavy` | half the tree is catalog paths, including matching `.envrc` entries, in per-service dirs |
| `padding` | `!pad*` files sorting before a late `zzz/` `.envrc` catalog (Tier-1 reserve) |
| `symlink` | directory-symlink virtual-path projection (`linkdir -> payload`), catalog task files only under `payload/` (no root copy) |
| `blob-bomb` | ~2 MiB `package.json` over the 1 MiB exec-config limit, fail-closed SVK9002 |

## Honest statistics

- A 0-FP claim needs sample size: the two-sided Wilson 95% upper bound at
  0/n is `z²/(n+z²)`, so certifying ≤2% FPR needs n≥189 benign cases
  (n=100 gives ≈3.7%). The pinned 100-change manifest therefore cannot
  certify the ≤2% gate by itself; it is a regression signal, and the
  interval is reported alongside the rate in the JSON report. The
  [held-out calibration](heldout-report.md) uses a larger sample.
- Resolving a 2-point recall difference between two versions needs
  roughly 1,000–2,000 paired cases; below that, report the interval.
- Timings are comparable only within one run on one runner; the weekly
  job's value is the trend and the absolute ceilings, not cross-run deltas.

## Running it

```sh
cargo build --locked --release
python3 scripts/make-synthetic-repo.py /tmp/synth-100k --files 100000
python3 scripts/bench.py --binary target/release/synvak \
    --repo /tmp/synth-100k --mode audit --runs 7 --report-out bench.json
# A/B against the previous release, interleaved:
python3 scripts/bench.py --binary target/release/synvak \
    --baseline-binary /path/to/previous/synvak \
    --repo /tmp/synth-100k --mode diff --runs 7
# Enforce ADR-0008 ceilings locally (audit 100k: RSS ≤ 256 MiB):
python3 scripts/bench.py --binary target/release/synvak \
    --repo /tmp/synth-100k --mode audit --max-rss-mib 256 --fail-on-budget
```

Microbenchmarks (`criterion`) remain deferred: ADR-0008 §3 allows them
only with maintainer approval, and the deterministic counters cover the
regression role without a new dependency.

## Sources

- rustc-perf collector README and glossary; Kobzol (2023-08-18) on the
  benchmark suite; PRs #902/#956/#1489 (historical-variance thresholds,
  human triage).
- Criterion.rs book: analysis process (warmup, Tukey fences as warnings).
- CodSpeed docs/blog (2025-07-30): runner CV measurements, per-benchmark
  thresholds, simulation vs walltime instruments.
- hyperfine README: warmup, direct execution, per-run exports.
- ripgrep `benchsuite/benchsuite`: pure-stdlib Python harness precedent.
- OWASP Benchmark Guide (TPR/FPR, Youden's J); Nyx methodology (pinning by
  SHA-256, case = one decision, ERROR excluded from rates, null on zero
  denominator); Brown, Cai & Dasgupta (1999) and NIST §7.2.4.1 (Wilson).
- SPEC/ICPE 2017 and Duet (2020): randomized interleaved trials on cloud.
- `getrusage(2)`/`wait4(2)` manuals for `ru_maxrss` semantics.
