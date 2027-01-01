#!/usr/bin/env python3
"""Exhaustive, reproducible macro-benchmark harness for synvak (stdlib only).

Methodology (see docs/calibration/benchmark-design.md): warmup runs, >=7
measured repetitions, median/MAD/p95 with Tukey outlier *warnings* (never
silent drops), interleaved A/B against a baseline binary (RMIT, seeded),
child peak RSS via wait4/ru_maxrss (exact only clearly above the
recording-harness RSS floor plus a 10% margin; an upper bound near or
below it, flagged per run via rss_exact), output SHA-256 determinism check,
and finding counts split so SVK9xxx incomplete-analysis findings can never
inflate true detections. Wall-clock deltas on shared CI runners are
informational only (ADR-0008 §3); pass --fail-on-budget to gate on the
absolute ADR-0008 ceilings instead of deltas.

Requires a Unix-like platform with os.wait4 (Linux/macOS measurement);
on Windows it exits with an explicit error (code 2) instead of measuring.

Examples:
  python3 scripts/bench.py --repo /tmp/synth-10k --mode audit --runs 7
  python3 scripts/bench.py --repo /tmp/synth-100k --mode diff --runs 7 \
      --baseline-binary /path/to/v0.2.1/synvak --report-out bench.json
"""

from __future__ import annotations

import argparse
import atexit
import hashlib
import json
import math
import os
import platform
import random
import shutil
import signal
import statistics
import subprocess
import sys
import tempfile
import threading
import time
from pathlib import Path
from typing import Any

try:
    import resource
except ImportError:  # Windows: wait4 is unavailable, but module must import.
    resource = None  # type: ignore[assignment]

Z_95 = 1.959963984540054  # standard normal 97.5th percentile

# Tiny native launcher used by --exact-rss: it forks/execs the target so the
# reported ru_maxrss is the target's own (plus ~2MiB of launcher), escaping
# the Python harness peak that fork inherits. Writes "maxrssKiB? user_us
# system_us status" (ru_maxrss in OS units) to $BENCH_METRICS and exits with
# the child's exit code (128+signal when killed).
LAUNCHER_C = r'''
#define _DEFAULT_SOURCE 1
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/resource.h>
#include <sys/wait.h>
#include <unistd.h>
int main(int argc, char **argv) {
    if (argc < 3 || strcmp(argv[1], "--") != 0) return 127;
    pid_t pid = fork();
    if (pid == 0) {
        execv(argv[2], &argv[2]);
        perror("execv");
        _exit(127);
    }
    if (pid < 0) return 127;
    int status = 0;
    struct rusage ru;
    if (wait4(pid, &status, 0, &ru) < 0) return 127;
    const char *path = getenv("BENCH_METRICS");
    if (path) {
        FILE *f = fopen(path, "w");
        if (f) {
            fprintf(f, "%ld %lld %lld %d\n", (long)ru.ru_maxrss,
                    (long long)ru.ru_utime.tv_sec * 1000000 + ru.ru_utime.tv_usec,
                    (long long)ru.ru_stime.tv_sec * 1000000 + ru.ru_stime.tv_usec,
                    status);
            fclose(f);
        }
    }
    if (WIFEXITED(status)) return WEXITSTATUS(status);
    if (WIFSIGNALED(status)) return 128 + WTERMSIG(status);
    return 127;
}
'''

_LAUNCHER_CACHE: Path | None = None


def build_launcher() -> Path:
    """Compile the exact-rss launcher once per process; RuntimeError if no cc."""
    global _LAUNCHER_CACHE
    if _LAUNCHER_CACHE is not None:
        return _LAUNCHER_CACHE
    cc = shutil.which("cc") or shutil.which("gcc") or shutil.which("clang")
    if cc is None:
        raise RuntimeError("no C compiler (cc/gcc/clang) found for --exact-rss launcher")
    workdir = Path(tempfile.mkdtemp(prefix="synvak-launcher-"))
    atexit.register(shutil.rmtree, workdir, ignore_errors=True)
    source = workdir / "launcher.c"
    binary = workdir / "launcher"
    source.write_text(LAUNCHER_C, encoding="utf-8")
    result = subprocess.run(
        [cc, "-O2", "-std=c11", str(source), "-o", str(binary)],
        capture_output=True, text=True, timeout=120, check=False,
    )
    if result.returncode != 0:
        raise RuntimeError(f"launcher compile failed: {result.stderr.strip()[:500]}")
    _LAUNCHER_CACHE = binary
    return binary


def _stats(values: list[float], *, integer: bool = False) -> dict[str, Any]:
    ordered = sorted(values)
    median = statistics.median(ordered)
    mad = statistics.median([abs(v - median) for v in ordered])
    p95 = ordered[max(0, math.ceil(0.95 * len(ordered)) - 1)]
    result: dict[str, Any] = {
        "min": ordered[0],
        "median": median,
        "mad": mad,
        "p95": p95,
        "max": ordered[-1],
        "mean": sum(ordered) / len(ordered),
    }
    if integer:
        return {k: int(round(v)) for k, v in result.items()}
    return {k: round(float(v), 3) for k, v in result.items()}


def tukey_outliers(values: list[float]) -> list[int]:
    """Indices outside the 1.5*IQR fences (Criterion-style warnings)."""
    if len(values) < 4:
        return []
    q1, _, q3 = statistics.quantiles(values, n=4, method="exclusive")
    iqr = q3 - q1
    low, high = q1 - 1.5 * iqr, q3 + 1.5 * iqr
    return [i for i, v in enumerate(values) if v < low or v > high]


def summarize_runs(runs: list[dict[str, Any]]) -> dict[str, Any]:
    if not runs:
        raise ValueError("at least one run is required")
    wall = [float(r["wall_ms"]) for r in runs]
    summary: dict[str, Any] = {
        "wall_ms": _stats(wall),
        "rss_kib": _stats([float(r["rss_kib"]) for r in runs], integer=True),
        "user_ms": _stats([float(r["user_ms"]) for r in runs]),
        "system_ms": _stats([float(r["system_ms"]) for r in runs]),
        "outliers_wall": tukey_outliers(wall),
        "runs": len(runs),
    }
    if all("rss_floor_kib" in run for run in runs):
        exact_runs = sum(1 for run in runs if run.get("rss_exact"))
        summary["rss_floor_kib"] = _stats(
            [float(run["rss_floor_kib"]) for run in runs], integer=True
        )
        summary["rss_exact_runs"] = exact_runs
        summary["rss_all_exact"] = exact_runs == len(runs)
    return summary


def wilson_interval(successes: int, total: int) -> tuple[float | None, float | None]:
    """Wilson score 95% interval for a proportion; (None, None) if n == 0."""
    if total == 0:
        return (None, None)
    if not 0 <= successes <= total:
        raise ValueError("successes must be within [0, total]")
    p = successes / total
    denom = 1 + Z_95**2 / total
    centre = (p + Z_95**2 / (2 * total)) / denom
    half = Z_95 * math.sqrt(p * (1 - p) / total + Z_95**2 / (4 * total**2)) / denom
    return (round(max(0.0, centre - half), 6), round(min(1.0, centre + half), 6))


def parse_report(data: bytes) -> dict[str, Any]:
    """Summarize one synvak JSON report; SVK9xxx counted separately."""
    try:
        doc = json.loads(data.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise ValueError(f"synvak output is not valid JSON: {exc}") from exc
    if not isinstance(doc, dict):
        raise ValueError("synvak output is not a JSON object")
    by_signal_entry: dict[str, int] = {}
    incomplete = 0
    if "findings" not in doc:
        raise ValueError("synvak output lacks the findings key")
    raw_findings = doc.get("findings")
    findings = [] if raw_findings is None else raw_findings
    if not isinstance(findings, list):
        raise ValueError("synvak findings is not a list")
    for finding in findings:
        if not isinstance(finding, dict):
            raise ValueError("synvak finding is not a JSON object")
        signal_id = str(finding.get("signal_id", "?"))
        if signal_id.startswith("SVK9"):
            incomplete += 1
            continue
        key = f"{signal_id}|{finding.get('db_entry_id') or ''}"
        by_signal_entry[key] = by_signal_entry.get(key, 0) + 1
    raw_scope = doc.get("scope")
    scope = {} if raw_scope is None else raw_scope
    if not isinstance(scope, dict):
        raise ValueError("synvak scope is not an object")
    return {
        "output_sha256": hashlib.sha256(data).hexdigest(),
        "findings_total": len(findings),
        "incomplete_svk9": incomplete,
        "by_signal_entry": dict(sorted(by_signal_entry.items())),
        "files_scanned": scope.get("files_scanned"),
        "files_skipped": scope.get("files_skipped"),
    }


def interleaved_order(rounds: int, seed: int) -> list[str]:
    """RMIT order: within each round the A/B order is seed-shuffled."""
    rng = random.Random(seed)
    order: list[str] = []
    for _ in range(rounds):
        pair = ["candidate", "baseline"]
        rng.shuffle(pair)
        order.extend(pair)
    return order


def wait4_supported(os_module: Any = os) -> bool:
    """True when the platform provides wait4/waitid child monitoring."""
    return hasattr(os_module, "wait4") and hasattr(os_module, "waitid")


def child_env() -> dict[str, str]:
    env = {k: v for k, v in os.environ.items() if not k.startswith("GIT_")}
    env["TZ"] = "UTC"
    env["LC_ALL"] = "C"
    return env


def resolve_binary(explicit: str | None) -> Path:
    if explicit:
        path = Path(explicit)
        if not path.is_file():
            raise ValueError(f"synvak binary not found at {path}")
        if not os.access(path, os.X_OK):
            raise ValueError(f"synvak binary is not executable: {path}")
        return path.resolve()
    for candidate in (Path("target/release/synvak"), Path("target/debug/synvak")):
        if candidate.is_file() and os.access(candidate, os.X_OK):
            return candidate.resolve()
    raise ValueError("no synvak binary found; build release or pass --binary")


def binary_info(path: Path, version_timeout_s: float = 5.0) -> dict[str, Any]:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1 << 20), b""):
            digest.update(chunk)
    try:
        version = subprocess.run(
            [str(path), "--version"], capture_output=True, text=True, errors="replace",
            env=child_env(), check=False, timeout=version_timeout_s,
        )
        version_text = (version.stdout or version.stderr).strip()
    except (OSError, subprocess.TimeoutExpired):
        version_text = ""
    return {
        "path": str(path),
        "sha256": digest.hexdigest(),
        "size_bytes": path.stat().st_size,
        "version": version_text,
    }


def build_argv(binary: Path, mode: str, repo: str, base: str, head: str) -> list[str]:
    if mode == "diff":
        return [str(binary), "diff", base, head, "--repo", repo, "--format", "json"]
    return [str(binary), "audit", head, "--repo", repo, "--format", "json"]


def run_once(
    argv: list[str], timeout_s: float = 300.0, launcher: Path | None = None
) -> tuple[dict[str, Any], bytes]:
    """Run once with a hard timeout; return sample metrics and stdout bytes.

    A watcher thread only *observes* exit via waitid(WNOWAIT); this thread
    is the sole owner of kill+wait4, so no reap race can deadlock or crash
    the harness. The timeout kills the child's whole process group
    (start_new_session), so grandchildren of wrapper scripts die too.
    A timed-out sample is marked as such
    and measure_binary checks the timeout flag before the exit code, so
    even a boundary exit_code=0 is treated as a timeout error. A launch
    failure (bad format, missing interpreter) yields exit code 127 with
    the OS error in the sample stderr, never a traceback.
    """
    floor_kib = 0
    if resource is not None:
        floor_kib = int(resource.getrusage(resource.RUSAGE_SELF).ru_maxrss)
        if sys.platform == "darwin":  # macOS reports bytes; Linux reports KiB.
            floor_kib //= 1024
    launch_error = ""
    timed_out = False
    with tempfile.TemporaryDirectory(prefix="synvak-bench-") as tmp:
        out_path, err_path = Path(tmp) / "out", Path(tmp) / "err"
        metrics_path = Path(tmp) / "metrics.txt"
        holder: dict[str, Any] = {}
        proc: subprocess.Popen[bytes] | None = None
        env_run = child_env()
        argv_run = argv
        if launcher is not None:
            env_run["BENCH_METRICS"] = str(metrics_path)
            argv_run = [str(launcher), "--", *argv]
        with out_path.open("wb") as out, err_path.open("wb") as err:
            start = time.perf_counter_ns()
            try:
                proc = subprocess.Popen(
                    argv_run, stdout=out, stderr=err, env=env_run,
                    start_new_session=True,
                )
            except OSError as exc:
                launch_error = str(exc)
            if proc is not None:
                exited = threading.Event()

                def watch() -> None:
                    try:
                        os.waitid(os.P_PID, proc.pid, os.WEXITED | os.WNOWAIT)
                    except OSError:
                        return
                    exited.set()

                def signal_group() -> None:
                    try:
                        os.killpg(proc.pid, signal.SIGKILL)
                    except (ProcessLookupError, PermissionError):
                        try:
                            os.kill(proc.pid, signal.SIGKILL)
                        except (ProcessLookupError, PermissionError):
                            pass

                watcher = threading.Thread(target=watch, daemon=True)
                watcher.start()
                try:
                    timed_out = not exited.wait(timeout_s)
                except BaseException:
                    # Interrupted (e.g. Ctrl-C): the child is in its own
                    # session and would otherwise be orphaned. Kill the
                    # group, reap, then let the interrupt propagate.
                    signal_group()
                    try:
                        os.wait4(proc.pid, 0)
                    except ChildProcessError:
                        pass
                    watcher.join(1.0)
                    raise
                if timed_out:
                    signal_group()
                _, status, usage = os.wait4(proc.pid, 0)
                signal_group()  # sweep grandchildren left after a normal exit
                holder["status"] = status
                holder["usage"] = usage
                watcher.join(1.0)
                proc.returncode = os.waitstatus_to_exitcode(status)
            wall_ms = (time.perf_counter_ns() - start) / 1_000_000.0
        data = out_path.read_bytes() if proc is not None else b""
        stderr_text = err_path.read_bytes()[:65_536].decode(errors="replace")
        if launcher is not None and metrics_path.is_file():
            try:
                holder["metrics"] = metrics_path.read_text(encoding="utf-8")
            except (OSError, UnicodeDecodeError):
                pass  # corrupt metrics: fall back to wait4-floor mode below
    if proc is None:
        return (
            {
                "wall_ms": round(wall_ms, 3),
                "user_ms": 0.0,
                "system_ms": 0.0,
                "rss_kib": 0,
                "rss_floor_kib": floor_kib,
                "rss_exact": False,
                "exit_code": 127,
                "timeout": False,
                "rss_mode": "wait4-floor",
                "stderr": launch_error[:500],
            },
            b"",
        )
    usage = holder["usage"]
    rss = usage.ru_maxrss
    user_ms = usage.ru_utime * 1000
    system_ms = usage.ru_stime * 1000
    rss_mode = "wait4-floor"
    exact_rss = False
    if launcher is not None and holder.get("metrics"):
        fields = holder["metrics"].split()
        parsed: list[int] = []
        if len(fields) == 4 and all(
            f.isascii() and f.isdigit() and len(f) <= 12 for f in fields
        ):
            parsed = [int(f) for f in fields]
        # ru_maxrss units are KiB on Linux but bytes on macOS; cap in KiB.
        rss_kib_cap = parsed[0] // 1024 if sys.platform == "darwin" and parsed else (parsed[0] if parsed else 0)
        if parsed and rss_kib_cap <= 16 * 1024 * 1024 and parsed[1] <= 10**15 and parsed[2] <= 10**15:
            rss, user_us, system_us = parsed[0], parsed[1], parsed[2]
            user_ms = user_us / 1000.0
            system_ms = system_us / 1000.0
            rss_mode = "launcher"
            exact_rss = True
    if sys.platform == "darwin":  # macOS reports bytes; Linux reports KiB.
        rss //= 1024
    sample = {
        "wall_ms": round(wall_ms, 3),
        "user_ms": round(user_ms, 3),
        "system_ms": round(system_ms, 3),
        "rss_kib": int(rss),
        "rss_mode": rss_mode,
        "rss_floor_kib": 0 if exact_rss else floor_kib,
        # Exact only when clearly above the harness floor: the floor is
        # sampled before Popen, whose own allocations can lift the peak
        # the child inherits by a few percent. Within the margin the
        # reported value is treated as an upper bound.
        "rss_exact": exact_rss or int(rss) > floor_kib + max(1024, floor_kib // 10),
        "exit_code": proc.returncode,
        "timeout": timed_out,
        "stderr": stderr_text.strip()[:500],
    }
    return sample, data


def measure_binary(
    label: str, binary: Path, args: argparse.Namespace, *, measured: bool = True
) -> tuple[list[dict[str, Any]], dict[str, Any] | None, list[str], set[str]]:
    argv = build_argv(binary, args.mode, args.repo, args.base, args.head)
    count = args.runs if measured else args.warmup
    samples: list[dict[str, Any]] = []
    findings: dict[str, Any] | None = None
    errors: list[str] = []
    hashes: set[str] = set()
    for _ in range(count):
        sample, data = run_once(
            argv, args.timeout_seconds, launcher=getattr(args, "launcher_path", None)
        )
        if sample.get("timeout"):
            errors.append(
                f"{label}: timed out after {args.timeout_seconds}s: {sample['stderr']}"
            )
            continue
        if sample["exit_code"] != 0:
            errors.append(
                f"{label}: synvak exited {sample['exit_code']}: {sample['stderr']}"
            )
            continue
        try:
            parsed = parse_report(data)
        except ValueError as exc:
            errors.append(f"{label}: {exc}")
            continue
        hashes.add(parsed["output_sha256"])
        if findings is None:
            findings = parsed
        if measured:
            samples.append(sample)
    if findings is not None and measured:
        findings = {**findings, "deterministic_output": len(hashes) == 1}
    return samples, findings, errors, hashes


def pct_delta(candidate: float, baseline: float) -> float | None:
    if baseline == 0:
        return None
    return round((candidate - baseline) / baseline * 100, 3)


def report_out_error(path: str) -> str | None:
    """Return an error string if the report path is not writable, else None."""
    try:
        with open(path, "a", encoding="utf-8"):
            pass
    except OSError as exc:
        return f"cannot write --report-out {path}: {exc}"
    return None


def install_sigterm_handler() -> Any:
    """Route SIGTERM through cleanup (kill+reap in run_once, atexit dirs).

    Python's default SIGTERM action skips both except-blocks and atexit,
    orphaning a session-detached child. Raising SystemExit unwinds through
    run_once's BaseException cleanup first. Returns the previous handler.
    """
    def _handler(signum: int, _frame: Any) -> None:
        raise SystemExit(128 + signum)

    try:
        return signal.signal(signal.SIGTERM, _handler)
    except (ValueError, OSError, AttributeError):
        return None


def main() -> int:
    parser = argparse.ArgumentParser(description=(__doc__ or "").partition("\n")[0])
    parser.add_argument("--binary", help="candidate synvak binary (default: target/release)")
    parser.add_argument("--baseline-binary", help="optional previous-release binary for interleaved A/B")
    parser.add_argument("--repo", required=True, help="repository path passed via --repo")
    parser.add_argument("--mode", choices=("audit", "diff"), default="audit")
    parser.add_argument("--base", default="base", help="diff base revision (default: base)")
    parser.add_argument("--head", default="HEAD")
    parser.add_argument("--runs", type=int, default=7, help="measured repetitions (default: 7)")
    parser.add_argument("--warmup", type=int, default=1, help="discarded warmup runs (default: 1)")
    parser.add_argument("--seed", type=int, default=42, help="RMIT shuffle seed (default: 42)")
    parser.add_argument(
        "--timeout-seconds", type=float, default=300.0,
        help="per-run hard timeout; a hung child is killed (default: 300)",
    )
    parser.add_argument("--max-wall-ms", type=float, help="informational unless --fail-on-budget")
    parser.add_argument("--max-rss-mib", type=float, help="informational unless --fail-on-budget")
    parser.add_argument("--fail-on-budget", action="store_true")
    parser.add_argument(
        "--exact-rss", action="store_true",
        help="compile and use the tiny C launcher so peak RSS is the child's "
             "own (plus ~2MiB launcher) instead of the harness floor",
    )
    parser.add_argument("--report-out", help="write the JSON report to this path")
    args = parser.parse_args()
    install_sigterm_handler()
    if args.runs < 1 or args.warmup < 0:
        parser.error("--runs must be >= 1 and --warmup >= 0")
    if not math.isfinite(args.timeout_seconds) or not 0 < args.timeout_seconds <= 86400:
        parser.error("--timeout-seconds must be finite, > 0 and <= 86400")
    if not wait4_supported():
        print(
            "ERROR: bench.py requires os.wait4 (Linux/macOS child rusage); "
            "this platform cannot measure child peak RSS",
            file=sys.stderr,
        )
        return 2
    try:
        candidate = resolve_binary(args.binary)
        baseline = resolve_binary(args.baseline_binary) if args.baseline_binary else None
    except ValueError as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 2
    if args.report_out:
        report_error = report_out_error(args.report_out)
        if report_error is not None:
            print(f"ERROR: {report_error}", file=sys.stderr)
            return 2

    launcher_path: Path | None = None
    if args.exact_rss:
        try:
            launcher_path = build_launcher()
        except (RuntimeError, subprocess.SubprocessError, OSError) as exc:
            print(f"ERROR: cannot build exact-rss launcher: {exc}", file=sys.stderr)
            return 2
    args.launcher_path = launcher_path

    binaries: dict[str, Path] = {"candidate": candidate}
    if baseline is not None:
        binaries["baseline"] = baseline
    errors: list[str] = []
    if baseline is not None and args.warmup:
        for label in interleaved_order(args.warmup, args.seed):
            one_warm = argparse.Namespace(**{**vars(args), "runs": 1, "warmup": 1})
            _, _, warm_errors, _ = measure_binary(
                label, binaries[label], one_warm, measured=False
            )
            errors.extend(warm_errors)
    else:
        for label, binary in binaries.items():
            _, _, warm_errors, _ = measure_binary(label, binary, args, measured=False)
            errors.extend(warm_errors)

    hashes_by_label: dict[str, set[str]] = {label: set() for label in binaries}
    samples: dict[str, list[dict[str, Any]]] = {label: [] for label in binaries}
    findings: dict[str, dict[str, Any] | None] = {}
    if baseline is None:
        runs, found, errs, _ = measure_binary("candidate", candidate, args)
        samples["candidate"], findings["candidate"] = runs, found
        errors.extend(errs)
    else:
        for label in interleaved_order(args.runs, args.seed):
            one = argparse.Namespace(**{**vars(args), "runs": 1, "warmup": 0})
            got, found, errs, hashes = measure_binary(label, binaries[label], one)
            samples[label].extend(got)
            if found is not None and label not in findings:
                findings[label] = found
            hashes_by_label[label].update(hashes)
            errors.extend(errs)
        for label, label_hashes in hashes_by_label.items():
            if findings.get(label):
                findings[label] = {
                    **findings[label],
                    "deterministic_output": len(label_hashes) == 1,
                }

    sections: dict[str, Any] = {}
    for label, label_samples in samples.items():
        if not label_samples:
            errors.append(f"{label}: no successful measured runs")
            continue
        sections[label] = {
            "summary": summarize_runs(label_samples),
            "samples": label_samples,
            "findings": findings.get(label),
        }

    comparison = None
    if baseline is not None and "candidate" in sections and "baseline" in sections:
        cand = sections["candidate"]["summary"]
        base = sections["baseline"]["summary"]
        comparison = {
            "wall_ms_median_pct_delta": pct_delta(cand["wall_ms"]["median"], base["wall_ms"]["median"]),
            "rss_kib_median_pct_delta": pct_delta(cand["rss_kib"]["median"], base["rss_kib"]["median"]),
        }

    breaches: list[str] = []
    if "candidate" in sections:
        summary = sections["candidate"]["summary"]
        if args.max_wall_ms is not None and summary["wall_ms"]["median"] > args.max_wall_ms:
            breaches.append(f"wall median {summary['wall_ms']['median']}ms > {args.max_wall_ms}ms")
        if args.max_rss_mib is not None and summary["rss_kib"]["median"] > args.max_rss_mib * 1024:
            breaches.append(f"rss median {summary['rss_kib']['median']}KiB > {args.max_rss_mib}MiB")

    report = {
        "schema_version": 1,
        "environment": {
            "platform": platform.platform(),
            "machine": platform.machine(),
            "python_version": platform.python_version(),
            "cpu_count": os.cpu_count(),
        },
        "binaries": {label: binary_info(path) for label, path in binaries.items()},
        "scenario": {"repo": args.repo, "mode": args.mode, "base": args.base,
                     "head": args.head, "runs": args.runs, "warmup": args.warmup,
                     "seed": args.seed, "timeout_seconds": args.timeout_seconds,
                     "exact_rss": args.exact_rss},
        "results": sections,
        "comparison": comparison,
        "budgets": {"max_wall_ms": args.max_wall_ms, "max_rss_mib": args.max_rss_mib,
                    "breaches": breaches, "enforced": args.fail_on_budget},
        "errors": errors,
    }
    if args.report_out:
        Path(args.report_out).write_text(
            json.dumps(report, indent=2, sort_keys=True) + "\n", encoding="utf-8"
        )
    for label, section in sections.items():
        s = section["summary"]
        print(f"{label}: median {s['wall_ms']['median']} ms, "
              f"p95 {s['wall_ms']['p95']} ms, peak RSS {s['rss_kib']['median']} KiB "
              f"({s['runs']} runs, outliers {s['outliers_wall']})")
        found = section.get("findings")
        if found is not None:
            print(f"{label}: findings_total={found.get('findings_total')} "
                  f"incomplete_svk9={found.get('incomplete_svk9')} "
                  f"files_scanned={found.get('files_scanned')} "
                  f"files_skipped={found.get('files_skipped')} "
                  f"deterministic_output={found.get('deterministic_output')}")
        if found and found.get("deterministic_output") is False:
            print(f"WARNING: {label}: nondeterministic output across runs")
    if comparison:
        print(f"delta vs baseline: wall {comparison['wall_ms_median_pct_delta']}%, "
              f"rss {comparison['rss_kib_median_pct_delta']}%")
    for breach in breaches:
        print(f"BUDGET: {breach}")
    for error in errors:
        print(f"ERROR: {error}", file=sys.stderr)
    if errors:
        return 2
    if args.fail_on_budget and breaches:
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
