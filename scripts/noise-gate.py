#!/usr/bin/env python3
"""ADR-0014 §2 Recall & Noise Calibration Gate for synvak.

Runs the compiled `synvak` binary against:
  1. Recall gate: all inert virtual-tree fixtures in `crates/synvak-db/db/fixtures/*/fixture.toml`,
     written directly into temporary bare git object stores (never checked out).
     Requires 100% recall on `match` cases and 0 false matches on `no_match`.
  2. Noise & latency gate: real commit/PR diffs from local repos or a pinned JSON
     manifest. Requires <= 2% high/critical alert rate (`--max-fp-rate`) and
     tracks ADR-0008 latency budgets (< 200 ms soft, < 1000 ms hard).

Examples:
  python3 scripts/noise-gate.py
  python3 scripts/noise-gate.py --repo . --sample-commits 20
  python3 scripts/noise-gate.py --repos-dir ../oss-corpus --sample-commits 5
  python3 scripts/noise-gate.py --manifest corpus.json --report-out gate.json
  python3 scripts/noise-gate.py --manifest corpus.json --release-latency
"""

from __future__ import annotations

import argparse
import base64
import json
import os
import subprocess
import sys
import tempfile
import time
import tomllib
from collections import Counter
from pathlib import Path
from typing import Any

DETERMINISTIC_GIT_ENV = {
    "GIT_AUTHOR_NAME": "synvak-gate",
    "GIT_AUTHOR_EMAIL": "gate@synvak.invalid",
    "GIT_AUTHOR_DATE": "2026-01-01T00:00:00Z",
    "GIT_COMMITTER_NAME": "synvak-gate",
    "GIT_COMMITTER_EMAIL": "gate@synvak.invalid",
    "GIT_COMMITTER_DATE": "2026-01-01T00:00:00Z",
    "GIT_CONFIG_NOSYSTEM": "1",
    "GIT_CONFIG_GLOBAL": "/dev/null",
}


def run_cmd(
    cmd: list[str], *, input_bytes: bytes | None = None, env: dict[str, str] | None = None
) -> tuple[int, bytes, bytes, float]:
    """Run a subprocess without shell expansion; return (rc, stdout, stderr, ms).

    Inherited GIT_* variables are scrubbed so caller repository state (GIT_DIR,
    GIT_INDEX_FILE, object stores, etc.) cannot redirect our git calls; this also
    drops user git transport settings such as GIT_SSH_COMMAND or GIT_ASKPASS, so
    callers that need custom auth or prompts must pass them in explicit `env`.
    Explicit `env` overrides are applied after scrubbing and preserved.
    """
    merged = {key: value for key, value in os.environ.items() if not key.startswith("GIT_")}
    if env:
        merged.update(env)
    t0 = time.perf_counter_ns()
    proc = subprocess.run(
        cmd, input=input_bytes, stdout=subprocess.PIPE, stderr=subprocess.PIPE, env=merged, check=False
    )
    return proc.returncode, proc.stdout, proc.stderr, (time.perf_counter_ns() - t0) / 1_000_000.0


def git_checked(cmd: list[str], *, input_bytes: bytes | None = None, env: dict[str, str] | None = None) -> str:
    rc, out, err, _ = run_cmd(cmd, input_bytes=input_bytes, env=env)
    if rc != 0:
        raise RuntimeError(f"{' '.join(cmd[:3])} failed: {err.decode(errors='replace').strip()}")
    return out.decode("utf-8").strip()


def resolve_binary(explicit: str | None) -> Path:
    if explicit:
        path = Path(explicit)
        if not path.is_file():
            sys.exit(f"ERROR: synvak binary not found at {path}")
        return path.resolve()
    for candidate in (Path("target/release/synvak"), Path("target/debug/synvak")):
        if candidate.is_file():
            return candidate.resolve()
    sys.exit("ERROR: no synvak binary found. Run `cargo build --release` or pass `--binary`.")


def build_commit_in_bare_repo(
    git_dir: Path, files: list[dict[str, Any]], fixture_dir: Path, parent: str | None = None
) -> str:
    """Write a fixture file list directly into a bare git object store (no checkout)."""
    index_path = git_dir / f"tmp-index-{time.perf_counter_ns()}"
    env = {**DETERMINISTIC_GIT_ENV, "GIT_DIR": str(git_dir), "GIT_INDEX_FILE": str(index_path)}
    try:
        if not files:
            tree_oid = git_checked(["git", "mktree"], input_bytes=b"", env=env)
        else:
            for item in files:
                raw_path = (
                    base64.b64decode(item["path_base64"]).decode("utf-8")
                    if "path_base64" in item
                    else item["path"]
                )
                if "symlink_target" in item:
                    mode, blob = "120000", item["symlink_target"].encode("utf-8")
                else:
                    mode = str(item.get("mode", "100644"))
                    if "content_base64" in item:
                        blob = base64.b64decode(item["content_base64"])
                    elif "content_file" in item:
                        blob = (fixture_dir / item["content_file"]).read_bytes()
                    else:
                        blob = item.get("content", "").encode("utf-8")
                blob_oid = git_checked(["git", "hash-object", "-w", "--stdin"], input_bytes=blob, env=env)
                git_checked(
                    ["git", "update-index", "--add", "--cacheinfo", f"{mode},{blob_oid},{raw_path}"],
                    env=env,
                )
            tree_oid = git_checked(["git", "write-tree"], env=env)
        commit_cmd = ["git", "commit-tree", tree_oid, "-m", "fixture"]
        if parent is not None:
            commit_cmd.extend(["-p", parent])
        return git_checked(commit_cmd, env=env)
    finally:
        if index_path.exists():
            index_path.unlink()


def summarize_latencies(values: list[float]) -> dict[str, float]:
    if not values:
        return {"min": 0.0, "p50": 0.0, "p95": 0.0, "max": 0.0}
    ordered = sorted(values)
    n = len(ordered)
    return {
        "min": round(ordered[0], 2),
        "p50": round(ordered[(n - 1) * 50 // 100], 2),
        "p95": round(ordered[(n - 1) * 95 // 100], 2),
        "max": round(ordered[-1], 2),
    }


def wilson_95(successes: int, total: int) -> list[float | None]:
    """Wilson 95% interval via bench.py (single source for the formula)."""
    scripts_dir = str(Path(__file__).resolve().parent)
    if scripts_dir not in sys.path:
        sys.path.insert(0, scripts_dir)
    from bench import wilson_interval

    lo, hi = wilson_interval(successes, total)
    return [lo, hi]


def run_recall_gate(binary: Path, fixtures_dir: Path) -> dict[str, Any]:
    """Verify 100% recall on `match` fixtures and 0 false matches on `no_match`."""
    fixture_files = sorted(fixtures_dir.glob("*/fixture.toml"))
    if not fixture_files:
        sys.exit(f"ERROR: no fixture.toml files found under {fixtures_dir}")

    pos_total = pos_ok = neg_total = neg_ok = 0
    failures: list[dict[str, Any]] = []
    latencies_ms: list[float] = []

    with tempfile.TemporaryDirectory(prefix="synvak-recall-") as tmp:
        bare_repo = Path(tmp) / "repo.git"
        git_checked(["git", "init", "--bare", "--quiet", str(bare_repo)], env=DETERMINISTIC_GIT_ENV)

        for fixture_path in fixture_files:
            entry_id = fixture_path.parent.name
            doc = tomllib.loads(fixture_path.read_text(encoding="utf-8"))
            for case in doc.get("case", []):
                name, expect = case["name"], case["expect"]
                if "files" in case:
                    head = build_commit_in_bare_repo(bare_repo, case["files"], fixture_path.parent)
                    cmd = [str(binary), "audit", head, "--repo", str(bare_repo), "--format", "json"]
                else:
                    base = build_commit_in_bare_repo(bare_repo, case.get("base", []), fixture_path.parent)
                    head = build_commit_in_bare_repo(
                        bare_repo, case.get("head", []), fixture_path.parent, parent=base
                    )
                    cmd = [str(binary), "diff", base, head, "--repo", str(bare_repo), "--format", "json"]

                rc, out, err, elapsed_ms = run_cmd(cmd)
                latencies_ms.append(elapsed_ms)
                if rc != 0:
                    failures.append(
                        {"entry_id": entry_id, "case": name, "expect": expect,
                         "reason": f"exit {rc}: {err.decode(errors='replace').strip()}"}
                    )
                    pos_total += expect == "match"
                    neg_total += expect != "match"
                    continue

                findings, invalid_report = _parse_report_findings(out)
                if invalid_report is not None:
                    failures.append(
                        {"entry_id": entry_id, "case": name, "expect": expect, "reason": invalid_report}
                    )
                    pos_total += expect == "match"
                    neg_total += expect != "match"
                    continue
                matched = any(f.get("db_entry_id") == entry_id for f in findings)
                if expect == "match":
                    pos_total += 1
                    if matched:
                        pos_ok += 1
                    else:
                        failures.append({"entry_id": entry_id, "case": name, "expect": "match", "reason": "missed"})
                else:
                    neg_total += 1
                    if not matched:
                        neg_ok += 1
                    else:
                        failures.append({"entry_id": entry_id, "case": name, "expect": "no_match", "reason": "false match"})

    recall = (pos_ok / pos_total) if pos_total else 0.0
    passed = pos_total > 0 and pos_ok == pos_total and neg_ok == neg_total and not failures
    return {
        "entries": len(fixture_files), "positives_total": pos_total, "positives_matched": pos_ok,
        "recall": recall, "negatives_total": neg_total, "negatives_clean": neg_ok,
        "failures": failures, "latency_ms": summarize_latencies(latencies_ms), "passed": passed,
    }


SEVERITY_RANK = {"info": 1, "low": 2, "medium": 3, "high": 4, "critical": 5}


def _parse_report_findings(out: bytes) -> tuple[list[dict[str, Any]] | None, str | None]:
    """Parse a JSON report and validate every finding's required fields."""
    try:
        report = json.loads(out.decode("utf-8"))
    except (ValueError, RecursionError) as exc:
        return None, f"invalid report JSON: {exc}"
    if not isinstance(report, dict):
        return None, "invalid report: top-level JSON value is not an object"
    findings = report.get("findings")
    if not isinstance(findings, list):
        return None, "invalid report: findings must be a list"
    for index, finding in enumerate(findings):
        if not isinstance(finding, dict):
            return None, f"invalid finding[{index}]: not a JSON object"
        signal_id = finding.get("signal_id")
        if not isinstance(signal_id, str) or not signal_id:
            return None, f"invalid finding[{index}]: signal_id must be a non-empty string"
        severity = finding.get("severity")
        if not isinstance(severity, str) or severity not in SEVERITY_RANK:
            return None, f"invalid finding[{index}]: severity must be one of {', '.join(SEVERITY_RANK)}"
        path = finding.get("untrusted_path")
        if not isinstance(path, str) or not path:
            return None, f"invalid finding[{index}]: untrusted_path must be a non-empty string"
        if "db_entry_id" in finding:
            entry_id = finding["db_entry_id"]
            if not isinstance(entry_id, str) or not entry_id:
                return None, f"invalid finding[{index}]: db_entry_id must be a non-empty string when present"
    return findings, None


def _validate_match_case(
    case: dict[str, Any], findings: list[dict[str, Any]]
) -> tuple[bool, str | None]:
    """Return (valid, failure_reason) for a match case's expectation witnesses."""
    expected_signals = case.get("expected_signals", [])
    if not isinstance(expected_signals, list) or any(
        not isinstance(signal, str) or not signal for signal in expected_signals
    ):
        return False, "invalid expected_signals: must be a list of non-empty strings"
    expected_entries = case.get("expected_db_entries", [])
    if not isinstance(expected_entries, list) or any(
        not isinstance(entry, str) or not entry for entry in expected_entries
    ):
        return False, "invalid expected_db_entries: must be a list of non-empty strings"
    has_min_severity = "min_severity" in case
    min_severity = case.get("min_severity")
    if has_min_severity and (
        not isinstance(min_severity, str) or min_severity not in SEVERITY_RANK
    ):
        return False, f"invalid min_severity: {min_severity!r}"
    if not expected_signals and not expected_entries and not has_min_severity:
        return False, "invalid match case: no expectations (expected_signals, expected_db_entries, min_severity)"
    missing_signals = [
        signal for signal in expected_signals
        if not any(f["signal_id"] == signal for f in findings)
    ]
    missing_entries = [
        entry for entry in expected_entries
        if not any(
            f.get("db_entry_id") == entry
            and (not expected_signals or f["signal_id"] in expected_signals)
            for f in findings
        )
    ]
    sev_ok = not has_min_severity or any(
        SEVERITY_RANK[f["severity"]] >= SEVERITY_RANK[min_severity]
        and (not expected_signals or f["signal_id"] in expected_signals)
        and (f.get("db_entry_id") is None or f["db_entry_id"] in expected_entries)
        for f in findings
    )
    if missing_signals or missing_entries or not sev_ok:
        return False, f"missing_signals={missing_signals}, missing_entries={missing_entries}, sev_ok={sev_ok}"
    return True, None


def run_incident_corpus(binary: Path, corpus_path: Path) -> dict[str, Any]:
    """Evaluate independent inert incident cases (multi-vector recalls + benign controls).

    Case-level problems (invalid reports, expectations, or unknown `expect`) are
    recorded as case failures; `sys.exit` is reserved for corpus-level errors.
    """
    doc = tomllib.loads(corpus_path.read_text(encoding="utf-8"))
    cases = doc.get("case", [])
    if not cases:
        sys.exit(f"ERROR: no [[case]] entries found in {corpus_path}")

    pos_total = pos_ok = ctrl_total = ctrl_ok = 0
    failures: list[dict[str, Any]] = []
    latencies_ms: list[float] = []

    with tempfile.TemporaryDirectory(prefix="synvak-incidents-") as tmp:
        bare_repo = Path(tmp) / "repo.git"
        git_checked(["git", "init", "--bare", "--quiet", str(bare_repo)], env=DETERMINISTIC_GIT_ENV)

        for case in cases:
            name, expect = case["name"], case["expect"]
            if "files" in case:
                head = build_commit_in_bare_repo(bare_repo, case["files"], corpus_path.parent)
                cmd = [str(binary), "audit", head, "--repo", str(bare_repo), "--format", "json"]
            else:
                base = build_commit_in_bare_repo(bare_repo, case.get("base", []), corpus_path.parent)
                head = build_commit_in_bare_repo(bare_repo, case.get("head", []), corpus_path.parent, parent=base)
                cmd = [str(binary), "diff", base, head, "--repo", str(bare_repo), "--format", "json"]

            rc, out, err, elapsed_ms = run_cmd(cmd)
            latencies_ms.append(elapsed_ms)
            if rc != 0:
                failures.append({"case": name, "expect": expect, "reason": f"exit {rc}: {err.decode(errors='replace').strip()}"})
                pos_total += expect == "match"
                ctrl_total += expect != "match"
                continue

            findings, invalid_report = _parse_report_findings(out)
            if invalid_report is not None:
                failures.append({"case": name, "expect": expect, "reason": invalid_report})
                pos_total += expect == "match"
                ctrl_total += expect != "match"
                continue

            if expect == "match":
                pos_total += 1
                matched, reason = _validate_match_case(case, findings)
                if matched:
                    pos_ok += 1
                else:
                    failures.append({"case": name, "expect": expect, "reason": reason})
            else:
                ctrl_total += 1
                if expect == "clean":
                    if not findings:
                        ctrl_ok += 1
                    else:
                        failures.append({"case": name, "expect": expect, "reason": f"unexpected findings: {len(findings)}"})
                elif expect == "no_high_or_critical":
                    hc = [f for f in findings if f["severity"] in ("high", "critical")]
                    if not hc:
                        ctrl_ok += 1
                    else:
                        failures.append({"case": name, "expect": expect, "reason": f"unexpected high/critical: {len(hc)}"})
                else:
                    failures.append({"case": name, "expect": expect, "reason": f"unknown expect '{expect}'"})

    recall = (pos_ok / pos_total) if pos_total else 0.0
    passed = pos_total > 0 and pos_ok == pos_total and ctrl_ok == ctrl_total and not failures
    return {
        "corpus": str(corpus_path), "positives_total": pos_total, "positives_matched": pos_ok,
        "recall": recall, "controls_total": ctrl_total, "controls_clean": ctrl_ok,
        "failures": failures, "latency_ms": summarize_latencies(latencies_ms), "passed": passed,
    }


def is_git_repo(path: Path) -> bool:
    return run_cmd(["git", "-C", str(path), "rev-parse", "--git-dir"])[0] == 0


def sample_commit_pairs(repo_path: Path, ref: str, count: int) -> list[tuple[str, str]]:
    out = git_checked(["git", "-C", str(repo_path), "rev-list", "--first-parent", f"--max-count={count + 1}", ref])
    oids = [line.strip() for line in out.splitlines() if line.strip()]
    return [(oids[i + 1], oids[i]) for i in range(len(oids) - 1)]


def ensure_bare_clone(url: str, name: str, clone_cache: Path) -> Path:
    """Clone as bare git dir with symlinks and hooks disabled (ADR-0007)."""
    clone_cache.mkdir(parents=True, exist_ok=True)
    safe = "".join(c if c.isalnum() or c in "._-" else "_" for c in name)
    target = clone_cache / f"{safe}.git"
    if not target.exists():
        git_checked(
            ["git", "-c", "core.symlinks=false", "-c", "core.hooksPath=/dev/null",
             "clone", "--bare", "--quiet", url, str(target)],
            env=DETERMINISTIC_GIT_ENV,
        )
    return target


def collect_pr_targets(args: argparse.Namespace) -> list[tuple[str, Path, str, str]]:
    targets: list[tuple[str, Path, str, str]] = []
    for raw_repo in args.repo:
        repo_path = Path(raw_repo).resolve()
        if not is_git_repo(repo_path):
            sys.exit(f"ERROR: not a git repository: {repo_path}")
        for base, head in sample_commit_pairs(repo_path, "HEAD", args.sample_commits):
            targets.append((repo_path.name, repo_path, base, head))

    if args.repos_dir:
        repos_dir = Path(args.repos_dir).resolve()
        if not repos_dir.is_dir():
            sys.exit(f"ERROR: --repos-dir is not a directory: {repos_dir}")
        for child in sorted(repos_dir.iterdir()):
            if child.is_dir() and is_git_repo(child):
                for base, head in sample_commit_pairs(child, "HEAD", args.sample_commits):
                    targets.append((child.name, child, base, head))

    if args.manifest:
        manifest_path = Path(args.manifest).resolve()
        manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
        for entry in manifest.get("repos", []):
            name = entry["name"]
            if "path" in entry:
                repo_path = (manifest_path.parent / entry["path"]).resolve()
                if not is_git_repo(repo_path):
                    sys.exit(f"ERROR: manifest repo path is not a git repo: {repo_path}")
            elif "url" in entry:
                if not args.clone_cache:
                    sys.exit(f"ERROR: manifest repo '{name}' uses a URL; pass `--clone-cache <dir>` to opt in.")
                repo_path = ensure_bare_clone(entry["url"], name, Path(args.clone_cache).resolve())
            else:
                sys.exit(f"ERROR: manifest repo '{name}' must define 'path' or 'url'")

            if "prs" in entry:
                for pair in entry["prs"]:
                    if len(pair) != 2:
                        sys.exit(f"ERROR: manifest repo '{name}' has invalid PR pair: {pair}")
                    targets.append((name, repo_path, pair[0], pair[1]))
            else:
                pairs = sample_commit_pairs(
                    repo_path, entry.get("ref", "HEAD"), int(entry.get("sample_commits", args.sample_commits))
                )
                targets.extend((name, repo_path, b, h) for b, h in pairs)
    return targets


RELEASE_MAX_TYPICAL_FILES = 50
RELEASE_MAX_TYPICAL_BYTES = 5 * 1024 * 1024


def classify_target(repo_path: Path, base: str, head: str) -> dict[str, Any]:
    """Measure changed paths and content bytes of a diff for release classification."""
    prefix = ["git", "--no-replace-objects", "-C", str(repo_path)]
    rc, out, err, _ = run_cmd(prefix + ["diff-tree", "-r", "--no-renames", "--ignore-submodules=none", "--raw", "-z", base, head])
    if rc != 0:
        raise RuntimeError(f"git diff-tree failed: {err.decode(errors='replace').strip()}")
    fields = out.split(b"\0")
    if fields and fields[-1] == b"":
        fields.pop()
    if len(fields) % 2:
        raise RuntimeError("malformed git diff-tree output")
    seen: set[bytes] = set()
    blobs: list[str] = []
    for index in range(0, len(fields), 2):
        header, path = fields[index], fields[index + 1]
        parts = header.split()
        if len(parts) != 5 or not parts[0].startswith(b":"):
            raise RuntimeError("malformed git diff-tree record")
        if path in seen:
            continue
        seen.add(path)
        old_mode, new_mode, old_oid, new_oid, status = (
            parts[0][1:], parts[1], parts[2], parts[3], parts[4]
        )
        mode, oid = (old_mode, old_oid) if status == b"D" else (new_mode, new_oid)
        if mode in (b"120000", b"160000"):
            continue
        if not oid or any(c not in b"0123456789abcdefABCDEF" for c in oid):
            raise RuntimeError("malformed git diff-tree record")
        blobs.append(oid.decode("ascii"))
    total_bytes = 0
    if blobs:
        rc, out, err, _ = run_cmd(
            prefix + ["cat-file", "--batch-check"],
            input_bytes=("\n".join(blobs) + "\n").encode(),
        )
        if rc != 0:
            raise RuntimeError(f"git cat-file failed: {err.decode(errors='replace').strip()}")
        lines = out.decode("utf-8", errors="replace").splitlines()
        if len(lines) != len(blobs):
            raise RuntimeError("malformed git cat-file output")
        for line in lines:
            parts = line.split()
            if len(parts) != 3 or parts[1] != "blob" or not parts[2].isdigit():
                raise RuntimeError(f"unexpected git cat-file line: {line}")
            total_bytes += int(parts[2])
    reasons = []
    if len(seen) > RELEASE_MAX_TYPICAL_FILES:
        reasons.append("files>50")
    if total_bytes > RELEASE_MAX_TYPICAL_BYTES:
        reasons.append("bytes>5MiB")
    return {
        "changed_paths": len(seen), "changed_bytes": total_bytes,
        "typical": not reasons, "out_of_class_reasons": reasons,
    }


def run_noise_gate(
    binary: Path, targets: list[tuple[str, Path, str, str]], *,
    max_fp_rate: float, soft_latency_ms: int, hard_latency_ms: int,
    release_latency: bool = False,
) -> dict[str, Any]:
    latencies_ms: list[float] = []
    signal_counts: Counter[str] = Counter()
    flagged_prs: list[dict[str, Any]] = []
    errors: list[dict[str, Any]] = []
    slow_soft = 0
    slow_hard: list[dict[str, Any]] = []
    release: dict[str, Any] = {
        "enabled": True, "typical": [], "out_of_class": [], "classification_errors": [],
        "hard_breaches": [], "over_soft": [],
    }
    typical_evaluated = typical_errors = 0

    for repo_name, repo_path, base, head in targets:
        cmd = [str(binary), "diff", base, head, "--repo", str(repo_path), "--format", "json"]
        rc, out, err, elapsed_ms = run_cmd(cmd)
        latencies_ms.append(elapsed_ms)
        classification = None
        if release_latency:
            try:
                classification = classify_target(repo_path, base, head)
            except RuntimeError as exc:
                release["classification_errors"].append({
                    "repo": repo_name, "base": base, "head": head, "error": str(exc),
                })
        if elapsed_ms >= soft_latency_ms:
            slow_soft += 1
        if elapsed_ms >= hard_latency_ms:
            slow_hard.append({"repo": repo_name, "base": base, "head": head, "elapsed_ms": round(elapsed_ms, 2)})
        if release_latency and classification is not None:
            entry = {
                "repo": repo_name, "base": base, "head": head,
                "changed_paths": classification["changed_paths"],
                "changed_bytes": classification["changed_bytes"],
            }
            if classification["typical"]:
                release["typical"].append(entry)
                if elapsed_ms >= soft_latency_ms:
                    release["over_soft"].append({**entry, "elapsed_ms": elapsed_ms})
                if elapsed_ms >= hard_latency_ms:
                    release["hard_breaches"].append({**entry, "elapsed_ms": elapsed_ms})
                if rc == 0:
                    typical_evaluated += 1
                else:
                    typical_errors += 1
            else:
                release["out_of_class"].append({**entry, "reasons": classification["out_of_class_reasons"]})
        if rc != 0:
            errors.append(
                {"repo": repo_name, "base": base, "head": head, "exit_code": rc,
                 "stderr": err.decode(errors="replace").strip()}
            )
            continue

        report = json.loads(out.decode("utf-8"))
        hc = [f for f in report.get("findings", []) if f.get("severity") in ("high", "critical")]
        for f in hc:
            key = f"{f['signal_id']} ({f['db_entry_id']})" if "db_entry_id" in f else f["signal_id"]
            signal_counts[key] += 1
        if hc:
            flagged_prs.append({
                "repo": repo_name, "base": base, "head": head, "elapsed_ms": round(elapsed_ms, 2),
                "high_critical_count": len(hc),
                "findings": [
                    {"severity": f["severity"], "signal_id": f["signal_id"],
                     "db_entry_id": f.get("db_entry_id"), "untrusted_path": f.get("untrusted_path")}
                    for f in hc
                ],
            })

    evaluated = len(targets) - len(errors)
    rate = (len(flagged_prs) / evaluated) if evaluated > 0 else 1.0
    entry_flagged: Counter[str] = Counter()
    for pr in flagged_prs:
        entries = {
            f.get("db_entry_id") or f["signal_id"] for f in pr["findings"]
        }
        for entry in entries:
            entry_flagged[entry] += 1
    per_entry_fp_rate = {
        entry: {
            "flagged_prs": count,
            "evaluated_prs": evaluated,
            "rate": round(count / evaluated, 6) if evaluated else 0.0,
            "wilson_95": wilson_95(count, evaluated),
        }
        for entry, count in sorted(entry_flagged.items())
    }
    result = {
        "total_prs": len(targets), "evaluated_prs": evaluated, "error_prs": len(errors),
        "flagged_prs_count": len(flagged_prs), "flagged_rate": round(rate, 6),
        "flagged_rate_wilson_95": wilson_95(len(flagged_prs), evaluated),
        "per_entry_fp_rate": per_entry_fp_rate,
        "max_fp_rate": max_fp_rate, "signal_breakdown": dict(signal_counts.most_common()),
        "flagged_prs": flagged_prs, "errors": errors, "latency_ms": summarize_latencies(latencies_ms),
        "over_soft_budget_count": slow_soft, "over_hard_budget": slow_hard,
        "passed": evaluated > 0 and not errors and rate <= max_fp_rate,
    }
    if release_latency:
        reasons = []
        if release["classification_errors"]:
            reasons.append(f"{len(release['classification_errors'])} classification error(s)")
        if release["hard_breaches"]:
            reasons.append(
                f"{len(release['hard_breaches'])} hard latency breach(es) at ≥ {hard_latency_ms} ms"
            )
        if typical_errors:
            reasons.append(f"{typical_errors} typical target error(s)")
        if typical_evaluated == 0:
            reasons.append("no evaluated typical targets")
        release.update({
            "passed": not reasons,
            "typical_count": len(release["typical"]),
            "evaluated_typical_count": typical_evaluated,
            "out_of_class_count": len(release["out_of_class"]),
            "classification_error_count": len(release["classification_errors"]),
            "over_soft_count": len(release["over_soft"]),
            "reasons": reasons,
        })
        result["release_latency"] = release
    return result


def print_summary(result: dict[str, Any]) -> None:
    print(f"synvak binary: {result['binary']}")
    if "recall" in result:
        r = result["recall"]
        print(
            f"\n[Recall Gate: {'PASS' if r['passed'] else 'FAIL'}] "
            f"{r['positives_matched']}/{r['positives_total']} positives ({r['recall'] * 100:.1f}%), "
            f"{r['negatives_clean']}/{r['negatives_total']} negatives clean across {r['entries']} db entries "
            f"(p50={r['latency_ms']['p50']}ms, max={r['latency_ms']['max']}ms)"
        )
        for fail in r["failures"]:
            print(f"  FAIL {fail['entry_id']}::{fail['case']} ({fail['expect']}): {fail['reason']}")

    if "incidents" in result:
        inc = result["incidents"]
        print(
            f"\n[Incident Corpus: {'PASS' if inc['passed'] else 'FAIL'}] "
            f"{inc['positives_matched']}/{inc['positives_total']} incidents detected ({inc['recall'] * 100:.1f}%), "
            f"{inc['controls_clean']}/{inc['controls_total']} benign controls clean "
            f"(p50={inc['latency_ms']['p50']}ms, max={inc['latency_ms']['max']}ms)"
        )
        for fail in inc["failures"]:
            print(f"  FAIL {fail['case']} ({fail['expect']}): {fail['reason']}")

    if "noise" in result:
        n = result["noise"]
        lat = n["latency_ms"]
        print(
            f"\n[Noise Gate: {'PASS' if n['passed'] else 'FAIL'}] "
            f"{n['flagged_prs_count']}/{n['evaluated_prs']} PRs with high/critical "
            f"({n['flagged_rate'] * 100:.2f}%, threshold <= {n['max_fp_rate'] * 100:.2f}%), "
            f"errors={n['error_prs']}\n"
            f"  Latency: min={lat['min']}ms p50={lat['p50']}ms p95={lat['p95']}ms max={lat['max']}ms "
            f"(≥{result['soft_latency_ms']}ms: {n['over_soft_budget_count']}, "
            f"≥{result['hard_latency_ms']}ms: {len(n['over_hard_budget'])})"
        )
        release = n.get("release_latency")
        if release is not None:
            print(
                f"  [Release Latency: {'PASS' if release['passed'] else 'FAIL'}] "
                f"typical={release['typical_count']} evaluated={release['evaluated_typical_count']} "
                f"out_of_class={release['out_of_class_count']} "
                f"(soft ≥{result['soft_latency_ms']}ms: {release['over_soft_count']}, "
                f"hard ≥{result['hard_latency_ms']}ms: {len(release['hard_breaches'])})"
            )
            for breach in release["hard_breaches"]:
                print(
                    f"    HARD BREACH {breach['repo']} {breach['base'][:10]}..{breach['head'][:10]}: "
                    f"{breach['elapsed_ms']}ms ≥ {result['hard_latency_ms']}ms"
                )
            for item in release["out_of_class"]:
                print(
                    f"    EXCLUDED {item['repo']} {item['base'][:10]}..{item['head'][:10]}: "
                    f"{', '.join(item['reasons'])}"
                )
            for reason in release["reasons"]:
                print(f"    FAIL: {reason}")
        if n["signal_breakdown"]:
            print("  High/critical signals:")
            for sig, count in n["signal_breakdown"].items():
                print(f"    {sig}: {count}")
        if n["flagged_prs"]:
            print("  Flagged PRs (triage to confirm true vs false positives):")
            for pr in n["flagged_prs"][:20]:
                sigs = ", ".join(f"{f['signal_id']}@{f['untrusted_path']}" for f in pr["findings"])
                print(f"    {pr['repo']} {pr['base'][:10]}..{pr['head'][:10]} -> {sigs}")
            if len(n["flagged_prs"]) > 20:
                print(f"    ... ({len(n['flagged_prs']) - 20} more; see --report-out)")
        for err in n["errors"][:10]:
            print(f"  ERROR {err['repo']} {err['base'][:10]}..{err['head'][:10]} (exit {err['exit_code']}): {err['stderr']}")
    else:
        print("\n[Noise Gate: SKIPPED] Pass --repo, --repos-dir, or --manifest to evaluate PRs.")
    print(f"\nOverall Gate: {'PASS' if result['passed'] else 'FAIL'}")


def parse_args() -> argparse.Namespace:
    p = argparse.ArgumentParser(description="ADR-0014 §2 Recall & Noise Calibration Gate")
    p.add_argument("--binary", help="Path to compiled synvak binary")
    p.add_argument("--fixtures-dir", default="crates/synvak-db/db/fixtures", help="Inert fixtures dir (default: crates/synvak-db/db/fixtures)")
    p.add_argument("--incident-corpus", help="TOML file with independent inert incident cases")
    p.add_argument("--skip-recall", action="store_true", help="Skip fixture recall gate")
    p.add_argument("--repo", action="append", default=[], help="Local git repo to sample (repeatable)")
    p.add_argument("--repos-dir", help="Directory containing local git repository clones")
    p.add_argument("--manifest", help="JSON manifest describing a reproducible PR corpus")
    p.add_argument("--clone-cache", help="Bare-clone cache dir for manifest URLs (network off unless set)")
    p.add_argument("--sample-commits", type=int, default=5, help="Commits per repo without explicit PRs (default: 5)")
    p.add_argument("--max-fp-rate", type=float, default=0.02, help="Max high/critical PR rate (default: 0.02)")
    p.add_argument("--soft-latency-ms", type=int, default=200, help="ADR-0008 soft target in ms (default: 200)")
    p.add_argument("--hard-latency-ms", type=int, default=1000, help="ADR-0008 hard ceiling in ms (default: 1000)")
    p.add_argument(
        "--release-latency", action="store_true",
        help="Fail release on hard latency for typical diffs (<= 50 paths, <= 5 MiB)",
    )
    p.add_argument("--report-out", help="Write full JSON calibration report to this path")
    return p.parse_args()


def main() -> int:
    args = parse_args()
    binary = resolve_binary(args.binary)
    result: dict[str, Any] = {
        "binary": str(binary), "soft_latency_ms": args.soft_latency_ms, "hard_latency_ms": args.hard_latency_ms,
    }
    passed = True
    if not args.skip_recall:
        recall = run_recall_gate(binary, Path(args.fixtures_dir).resolve())
        result["recall"] = recall
        passed = passed and recall["passed"]
    if args.incident_corpus:
        incidents = run_incident_corpus(binary, Path(args.incident_corpus).resolve())
        result["incidents"] = incidents
        passed = passed and incidents["passed"]
    targets = collect_pr_targets(args)
    if targets or args.release_latency:
        noise = run_noise_gate(
            binary, targets, max_fp_rate=args.max_fp_rate,
            soft_latency_ms=args.soft_latency_ms, hard_latency_ms=args.hard_latency_ms,
            release_latency=args.release_latency,
        )
        result["noise"] = noise
        passed = passed and noise["passed"]
        if "release_latency" in noise:
            passed = passed and noise["release_latency"]["passed"]
    result["passed"] = passed
    print_summary(result)
    if args.report_out:
        Path(args.report_out).write_text(json.dumps(result, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    return 0 if passed else 1


if __name__ == "__main__":
    raise SystemExit(main())
