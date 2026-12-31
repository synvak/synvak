# Benchmark baseline — 100k synthetic repository

First local baseline produced by the harness in
[benchmark design](benchmark-design.md). One machine, one run: this is the
starting point for the weekly trend, not a cross-machine claim.

## Setup

- Repository: `scripts/make-synthetic-repo.py --files 100000` (uniform
  scenario, deterministic, never checked out).
- Binary: release build, `synvak 0.2.1`, 2,689,400 bytes,
  SHA-256 `8d36be3577daf1c5593b34918cbc8977a799d4c07efe770377708075cf9e4068`.
  No Rust source changed between `v0.2.1` and this baseline.
- Machine: Linux x86_64 (kernel 7.4.0), 16 CPUs, Python 3.14.10.
- Method: 1 warmup + 7 measured runs per mode (`scripts/bench.py`);
  `TZ=UTC`, `LC_ALL=C`, child peak RSS from `wait4`/`ru_maxrss`.

## Results

| Mode | Median wall | p95 wall | Min–max wall | MAD | Median peak RSS |
|---|---|---|---|---|---|
| `audit HEAD` (100k) | 194.770 ms | 211.028 ms | 192.150–211.028 ms | 1.606 ms | 65,772 KiB (≈64 MiB) |
| `diff base HEAD` (100k) | 391.309 ms | 433.386 ms | 389.816–433.386 ms | 1.424 ms | 101,908 KiB (≈100 MiB) |

User/system medians: audit 174.060 / 20.825 ms; diff 361.000 / 29.717 ms.
One audit sample was flagged by the Tukey fence and kept in the data (the
median is unaffected at the reported precision); outliers are warnings,
never dropped silently.

Findings sanity: audit reported the 5 catalog findings of the synthetic
tree, diff reported 1, both with 0 `SVK9xxx` incomplete findings, and
stdout was byte-identical across all repetitions of each mode.

## Against ADR-0008 §1 budgets

| Budget | Ceiling | Measured (median) | Verdict |
|---|---|---|---|
| `audit`, 100k files | < 10 s, RSS ≤ 256 MiB | 0.195 s, 64 MiB | within |
| `diff`, 100k files | < 2 s, RSS ≤ 384 MiB | 0.391 s, 100 MiB | within |
| Release binary (strip+LTO class) | < 15 MB | 2.69 MB | within |

## Verification at baseline time

`cargo fmt --check`, `cargo clippy --all-targets -- -D warnings`,
`cargo test --workspace --locked` (501 passed), `cargo deny check`,
`scripts/check-file-lines.sh` (only pre-existing soft-target warnings),
and the Python suites (`test_noise_gate.py` 30 tests,
`test_bench.py` 15 tests) all pass.

## Caveats

- Single local machine; wall times are indicative only. The weekly CI job
  produces the trend; compare within a run (interleaved A/B), never
  against these absolutes from another runner.
- `ru_maxrss` is the largest single-process peak, not a tree sum.
- The synthetic tree is uniform by design; `catalog-heavy`, `padding`,
  and `symlink` scenarios run at 10k in the weekly job.

## Reproduce

```sh
cargo build --locked --release
python3 scripts/make-synthetic-repo.py /tmp/synth-100k --files 100000
python3 scripts/bench.py --binary target/release/synvak \
    --repo /tmp/synth-100k --mode audit --runs 7 --warmup 1 \
    --max-rss-mib 256 --fail-on-budget --report-out bench-audit.json
python3 scripts/bench.py --binary target/release/synvak \
    --repo /tmp/synth-100k --mode diff --runs 7 --warmup 1 \
    --max-rss-mib 384 --max-wall-ms 2000 --report-out bench-diff.json
```
