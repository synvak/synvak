# Calibration Report — Held-Out Repositories

Noise on a new sample of repositories, 27 of 30 never used in an earlier calibration. **The noise gate of [ADR-0014 §2](../adr/0014-phased-roadmap-and-noise-validation-gates.md) failed on the first run**, and one unchanged file in one repository caused almost all of it. [After the fix](#after-the-fix) it passes.

## Results

| Sample | Changes | With `high` or `critical` | Wilson 95% | Target | Verdict |
| --- | --- | --- | --- | --- | --- |
| Pinned ([`heldout-oss-manifest.json`](heldout-oss-manifest.json)) | 300 | 11 (3.67%) | 2.06% to 6.45% | at most 2% | **FAIL** |
| Same rule, 60 per repository (not pinned) | 1,800 | 61 (3.39%) | 2.65% to 4.33% | at most 2% | **FAIL** |

There were no errors. On the pinned sample, `diff` took 14.92 ms at the median, 66.05 ms at p95, and 72.66 ms at most.

- **Build:** Linux x86_64, `cargo build --release --locked`, with the Rust code of `main` after `v0.2.1`.
- **Database digest (`db_sha256`):** `962e9cd88081cb8c9f54394cbfff58e7f74a5e823be2023fc7c4ca43f94b035d`
- **Date:** 2027-01-01

## Corpus

30 repositories. None is in the `v0.2.0` manifest; three (`bubbletea`, `cobra`, and `requests`) are in the older `v0.1.1` one, with other changes, and had no alert here. From each one, the newest changes on the default branch whose subject has a pull request number. The repositories and the rule were fixed before the first scan.

The changes of one repository are not independent of each other, so the intervals above are narrower than they should be.

## What the alerts were

| Changes, of 1,800 | Repository | Finding | Verdict |
| --- | --- | --- | --- |
| 60 | `trivy` | `SVK9002` on `wrong-composer-json/composer.json` | Noise: none of them touches the file |
| 1 | `mcp-python-sdk` | `SVK5006`: marks `package-lock.json` as `linguist-generated` | The rule works as designed, but the change is harmless |

`trivy` keeps a test file that is invalid JSON on purpose. `synvak` cannot parse it, and an unanalyzed file is never subtracted in `diff`, so **every** pull request of that repository has the finding. `SVK9xxx` signals cannot be hidden by `synvak.toml`, so the project has no way to use `--fail-on high`.

The same file is reported twice, and the second message is wrong: it says that "local script references exceed analysis budget", when the cause is the same parse failure.

The other 28 repositories had no alert in 1,680 changes. That does not pass the gate: leaving `trivy` out after seeing the result would be choosing the sample.

## After the fix

An unchanged strict JSON file with a syntax error is now `medium` in `diff`, and is reported once ([ADR-0009 §4](../adr/0009-output-formats-exit-codes-and-signal-ids.md)). The same two samples, run again:

| Sample | With `high` or `critical` | Wilson 95% | Verdict |
| --- | --- | --- | --- |
| Pinned, 300 changes | 1 (0.33%) | 0.06% to 1.86% | **PASS** |
| 60 per repository, 1,800 changes | 1 (0.06%) | 0.01% to 0.31% | **PASS** |

On the pinned sample, no finding of any other repository changed. The sample showed the problem, so it is no longer an independent check of the fix.

## Whole repositories

`audit` also ran on the 30 repositories. 12 have a `high` or `critical` finding, and in 7 of them it is `SVK5006`, mostly `linguist-generated` and `linguist-vendored` rules for files that really are generated or vendored.

## Reproduction

```sh
cargo build --release --locked -p synvak
python3 scripts/noise-gate.py \
  --skip-recall \
  --binary target/release/synvak \
  --manifest docs/calibration/heldout-oss-manifest.json \
  --clone-cache /tmp/synvak-heldout-cache
```

The last option downloads 6.2 GB of bare clones. Nothing in them is checked out or run.
