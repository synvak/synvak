# Quality campaign — 2026-12-31

One local campaign over the benchmark suite in
[benchmark design](benchmark-design.md): performance matrix with exact RSS,
detection-quality gates, a self-audit, and an interleaved A/B against the
published `v0.2.1` release binary. Single machine (Linux x86_64, 16 CPUs);
wall times are local indications, not cross-machine claims.

## Setup

- Candidate: `feat/benchmark-suite` HEAD `ad6af32`, release build
  SHA-256 `8d36be3577daf1c5…` (no Rust changed on this branch, so the code
  is post-`v0.2.1` main #131–#135).
- Baseline: published `v0.2.1` musl tarball from GitHub Releases, checksum
  verified against `SHA256SUMS` (`4ed2fe09…` for the tarball).
- Harness: `scripts/bench.py --exact-rss`, warmup 1, 7 measured runs
  (5 for scenarios, 3 for self-audit), A/B seed 42 interleaved.
  Every sample below is launcher-mode exact RSS.

## Performance matrix (median wall / median peak RSS)

| Scenario | Mode | Wall | Peak RSS | Findings | SVK9xxx |
|---|---|---|---|---|---|
| uniform 10k | audit | 20.679 ms | 10,940 KiB | 5 | 0 |
| uniform 10k | diff | 39.339 ms | 14,140 KiB | 1 | 0 |
| uniform 100k | audit | 200.687 ms | 65,548 KiB | 5 | 0 |
| uniform 100k | diff | 393.417 ms | 101,600 KiB | 1 | 0 |
| catalog-heavy 10k | audit | 44.997 ms | 12,496 KiB | 5,001 | 1 |
| padding 10k | audit | 16.004 ms | 9,860 KiB | 3 | 0 |
| symlink 10k | audit | 20.931 ms | 10,856 KiB | 6 | 0 |
| blob-bomb 10k | audit | 20.175 ms | 10,784 KiB | 2 | 2 |
| synvak repo itself | audit | 6.180 ms | 5,124 KiB | 1 | 0 |

Budget verdicts (ADR-0008 §1, all within): 10k diff 39 ms < 150 ms hook
budget; 100k audit 0.201 s / 64 MiB < 10 s / 256 MiB; 100k diff
0.393 s / 99 MiB < 2 s / 384 MiB. Output was byte-identical across
repetitions in every scenario.

Scenario notes:

- `catalog-heavy` produces 5,000 `.envrc` findings, hitting the analysis
  reporting budget: the report ends with an honest `SVK9002`
  "findings exceed analysis reporting budget" (hence 5,001 total, 1 SVK9).
  This is the designed fail-closed cap working on a pathological tree.
- `blob-bomb` (2 MiB `package.json`) yields 2 × `SVK9002` fail-closed
  findings and nothing else — oversized configs are never analyzed open.
- `symlink` findings include both `payload/.envrc` and the projected
  `linkdir/.envrc`; `padding` still finds the late `zzz/` catalog.
- Self-audit finds exactly one medium: `pkg.cargo.build-script` on
  `crates/synvak-db/build.rs`, this repository's own legitimate build
  script. Expected self-reference, not a defect.

## A/B vs published v0.2.1 (100k, interleaved, exact RSS)

| Mode | Candidate (HEAD) | Baseline (v0.2.1 release) | Wall Δ | RSS Δ |
|---|---|---|---|---|
| audit | 197.683 ms / 65,568 KiB | 389.323 ms / 113,356 KiB | −49.2% | −42.2% |
| diff | 392.063 ms / 100,108 KiB | 811.550 ms / 196,236 KiB | −51.7% | −49.0% |

Both sides emit identical finding counts (5 audit / 1 diff, 0 SVK9xxx)
and deterministic output. Reading the delta honestly: the baseline is the
musl static release build and the candidate a local glibc build, so part
may be toolchain/libc; the rest is consistent with the post-release
changes that dominate tree walking (#131 indexed `DbLookup`, #132 shared
fold parents and bounded projected paths). No per-commit attribution was
attempted. One baseline sample per mode was Tukey-flagged and kept.

## Detection quality

`scripts/noise-gate.py --incident-corpus docs/calibration/incidents.toml`:

- Recall gate: **PASS** — 89/89 fixture positives matched, 46/46
  negatives clean across 31 db entries.
- Incident corpus: **PASS** — 25/25 incidents detected, 3/3 benign
  controls clean.
- Noise gate (real PR sampling): **not run in this campaign** — it needs
  a pinned manifest/clone cache (~700 MB for the 20-repo corpus) and was
  covered by the v0.2.0 calibration; the Wilson intervals it now prints
  remain the tool for judging any future run, and n=100 cannot certify
  the ≤2% FPR bound (see benchmark design).

## Reproduce

```sh
cargo build --locked --release
for s in catalog-heavy padding symlink blob-bomb; do
  python3 scripts/make-synthetic-repo.py /tmp/repo-$s --files 10000 --scenario $s
done
python3 scripts/make-synthetic-repo.py /tmp/repo-u100k --files 100000
python3 scripts/bench.py --binary target/release/synvak --exact-rss \
  --repo /tmp/repo-u100k --mode diff --runs 7 --warmup 1 \
  --max-rss-mib 384 --max-wall-ms 2000 --report-out diff.json
python3 scripts/noise-gate.py --binary target/release/synvak \
  --incident-corpus docs/calibration/incidents.toml
```
