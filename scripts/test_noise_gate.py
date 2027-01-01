"""Stdlib tests for scripts/noise-gate.py: FIX-02 incident witnesses and FIX-03 release latency."""

from __future__ import annotations

import contextlib
import importlib.util
import io
import json
import os
import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest import mock

SCRIPT = Path(__file__).with_name("noise-gate.py")
SPEC = importlib.util.spec_from_file_location("noise_gate", SCRIPT)
assert SPEC is not None and SPEC.loader is not None
noise_gate = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(noise_gate)


def finding(signal_id="SVK1001", severity="high", path=".vscode/tasks.json", **extra):
    item = {"signal_id": signal_id, "severity": severity, "untrusted_path": path, "message": "test"}
    item.update(extra)
    return item


def report(findings):
    return {"findings": findings}


def _toml_value(value):
    if isinstance(value, str):
        return json.dumps(value)
    if isinstance(value, bool):
        return "true" if value else "false"
    if isinstance(value, int):
        return str(value)
    if isinstance(value, list):
        return "[" + ", ".join(_toml_value(item) for item in value) + "]"
    raise TypeError(f"unsupported TOML test value: {value!r}")


def match_case(name="match", *, expect="match", expected_signals=None, expected_db_entries=None, min_severity=None):
    lines = ["[[case]]", f"name = {_toml_value(name)}", f"expect = {_toml_value(expect)}", "files = []"]
    if expected_signals is not None:
        lines.append(f"expected_signals = {_toml_value(expected_signals)}")
    if expected_db_entries is not None:
        lines.append(f"expected_db_entries = {_toml_value(expected_db_entries)}")
    if min_severity is not None:
        lines.append(f"min_severity = {_toml_value(min_severity)}")
    return "\n".join(lines) + "\n"


def corpus(*cases):
    return "\n".join(cases)


def _normalise_response(response):
    if isinstance(response, dict):
        return 0, json.dumps(response).encode(), b"", 1.0
    if isinstance(response, str):
        return 0, response.encode(), b"", 1.0
    if isinstance(response, bytes):
        return 0, response, b"", 1.0
    if len(response) == 4:
        rc, out, err, elapsed_ms = response
    else:
        rc, out, err = response
        elapsed_ms = 1.0
    if isinstance(out, dict):
        out = json.dumps(out)
    if isinstance(out, str):
        out = out.encode()
    if isinstance(err, str):
        err = err.encode()
    return int(rc), out, err, float(elapsed_ms)


def _patch_run(responses):
    remaining = iter(responses)

    def fake_run_cmd(cmd, *, input_bytes=None, env=None):
        if cmd[0] == "git":
            return 0, b"fake-oid\n", b"", 0.1
        try:
            response = next(remaining)
        except StopIteration as exc:
            raise AssertionError("unexpected extra synvak invocation") from exc
        return _normalise_response(response)

    return mock.patch.object(noise_gate, "run_cmd", side_effect=fake_run_cmd)


def run_incident(toml_text, responses):
    with tempfile.TemporaryDirectory() as tmp:
        path = Path(tmp) / "incidents.toml"
        path.write_text(toml_text, encoding="utf-8")
        with _patch_run(responses):
            return noise_gate.run_incident_corpus(Path("/fake/synvak"), path)


def run_recall(entry_id, toml_text, responses):
    with tempfile.TemporaryDirectory() as tmp:
        fixture_dir = Path(tmp) / "fixtures" / entry_id
        fixture_dir.mkdir(parents=True)
        (fixture_dir / "fixture.toml").write_text(toml_text, encoding="utf-8")
        with _patch_run(responses):
            return noise_gate.run_recall_gate(Path("/fake/synvak"), Path(tmp) / "fixtures")


def target(name="repo", base="base", head="head"):
    return (name, Path(f"/{name}"), base, head)


def git(repo, *args, input_bytes=None, env=None):
    inherited = {k: v for k, v in os.environ.items() if not k.startswith("GIT_")}
    merged = {**inherited, **noise_gate.DETERMINISTIC_GIT_ENV, **(env or {})}
    return subprocess.run(
        ["git", "-C", str(repo), *args], cwd=repo, input=input_bytes,
        capture_output=True, env=merged, check=True,
    ).stdout.decode().strip()


def _patch_gate(responses, classifications=None):
    """Stub git classification and synvak diff commands for run_noise_gate."""
    remaining = iter(responses)
    classifications = classifications or {}
    blob_sizes = {}
    counter = 0

    def fake_run_cmd(cmd, *, input_bytes=None, env=None):
        nonlocal counter
        if cmd[0] == "git":
            if "diff-tree" in cmd:
                conf = classifications.get((cmd[-2], cmd[-1]), {"files": 1, "bytes": 1})
                if "error" in conf:
                    return 128, b"", conf["error"].encode(), 0.1
                records = []
                for index in range(conf["files"]):
                    counter += 1
                    oid = f"{counter:040x}"
                    blob_sizes[oid] = conf["bytes"] if index == 0 else 0
                    records.append(f":000000 100644 {'0' * 40} {oid} A\0f{index}\0".encode())
                return 0, b"".join(records), b"", 0.1
            if "cat-file" in cmd:
                oids = input_bytes.decode().split()
                lines = [f"{oid} blob {blob_sizes[oid]}" for oid in oids]
                return 0, ("\n".join(lines) + ("\n" if lines else "")).encode(), b"", 0.1
            raise AssertionError(f"unexpected git command: {cmd}")
        try:
            response = next(remaining)
        except StopIteration as exc:
            raise AssertionError("unexpected extra synvak invocation") from exc
        return _normalise_response(response)

    return mock.patch.object(noise_gate, "run_cmd", side_effect=fake_run_cmd)


def run_gate(targets, responses, *, classifications=None, soft=200, hard=1000, max_fp=0.02, legacy=False, release_latency=True):
    kwargs = {"max_fp_rate": max_fp, "soft_latency_ms": soft, "hard_latency_ms": hard}
    if not legacy:
        kwargs["release_latency"] = release_latency
    with _patch_gate(responses, classifications):
        return noise_gate.run_noise_gate(Path("/fake/synvak"), targets, **kwargs)


INCIDENT_KEYS = {"corpus", "positives_total", "positives_matched", "recall", "controls_total", "controls_clean", "failures", "latency_ms", "passed"}
RECALL_KEYS = {"entries", "positives_total", "positives_matched", "recall", "negatives_total", "negatives_clean", "failures", "latency_ms", "passed"}


class IncidentEvaluationTests(unittest.TestCase):
    def test_vacuous_and_invalid_expectations_fail_case(self):
        bad_expectations = [
            ("vacuous", {}),
            ("signals-not-list", {"expected_signals": "SVK1001"}),
            ("signals-empty-item", {"expected_signals": [""]}),
            ("signals-non-string", {"expected_signals": [123]}),
            ("entries-not-list", {"expected_db_entries": "some.entry"}),
            ("entries-empty-item", {"expected_db_entries": [""]}),
            ("entries-non-string", {"expected_db_entries": [False]}),
            ("severity-non-string", {"expected_signals": ["SVK1001"], "min_severity": 3}),
            ("severity-empty", {"expected_signals": ["SVK1001"], "min_severity": ""}),
            ("severity-unknown", {"expected_signals": ["SVK1001"], "min_severity": "extreme"}),
        ]
        for label, fields in bad_expectations:
            with self.subTest(label=label):
                result = run_incident(corpus(match_case(name=label, **fields)), [report([finding()])])
                self.assertFalse(result["passed"])
                self.assertEqual(result["positives_matched"], 0)
                self.assertEqual(len(result["failures"]), 1)
                reason = result["failures"][0]["reason"]
                expected = "min_severity" if "min_severity" in fields else ("no expectations" if not fields else "invalid")
                self.assertIn(expected, reason)

    def test_unknown_expect_fails_case(self):
        result = run_incident(corpus(match_case(name="weird", expect="unknown-mode")), [report([])])
        self.assertFalse(result["passed"])
        self.assertEqual(result["controls_total"], 1)
        self.assertEqual(len(result["failures"]), 1)
        self.assertIn("unknown expect", result["failures"][0]["reason"])

    def test_malformed_findings_and_reports_fail_case(self):
        valid = finding()
        malformed_findings = [
            ("missing_path", {k: v for k, v in valid.items() if k != "untrusted_path"}),
            ("empty_path", {**valid, "untrusted_path": ""}),
            ("non_string_path", {**valid, "untrusted_path": 3}),
            ("invalid_severity", {**valid, "severity": "bogus"}),
            ("missing_signal", {k: v for k, v in valid.items() if k != "signal_id"}),
            ("empty_signal", {**valid, "signal_id": ""}),
            ("non_object_finding", "not-an-object"),
            ("empty_db_entry_id", {**valid, "db_entry_id": ""}),
            ("null_db_entry_id", {**valid, "db_entry_id": None}),
        ]
        for label, bad in malformed_findings:
            with self.subTest(kind="finding", label=label):
                result = run_incident(corpus(match_case(name=label, expected_signals=["SVK1001"])), [report([bad])])
                self.assertFalse(result["passed"])
                self.assertEqual(result["positives_matched"], 0)
                self.assertIn("invalid", result["failures"][0]["reason"])
        bad_reports = [
            ("malformed_json", b"{not-json"),
            ("top_level_list", "[]"),
            ("missing_findings", {"scope": {}}),
            ("findings_not_list", {"findings": {}}),
        ]
        for label, response in bad_reports:
            with self.subTest(kind="report", label=label):
                result = run_incident(corpus(match_case(name=label, expect="clean")), [response])
                self.assertFalse(result["passed"])
                self.assertEqual(result["controls_total"], 1)
                self.assertEqual(result["controls_clean"], 0)
                self.assertIn("invalid", result["failures"][0]["reason"])

    def test_extreme_json_inputs_fail_case_without_crashing(self):
        inputs = [
            ("huge_integer", '{"findings":[' + "9" * 5000 + "]}"),
            ("deep_nesting", "[" * 200000 + "]" * 200000),
        ]
        for label, payload in inputs:
            with self.subTest(label=label):
                result = run_incident(corpus(match_case(name=label, expect="clean")), [payload])
                self.assertFalse(result["passed"])
                self.assertEqual(result["controls_total"], 1)
                self.assertEqual(result["controls_clean"], 0)
                self.assertIn("invalid report", result["failures"][0]["reason"])

    def test_approved_positive_match_cases(self):
        husky = [
            finding("SVK1001", "medium", ".husky/pre-commit", db_entry_id="vcs.husky.git-hooks"),
            finding("SVK5004", "high", "tools/helper.sh"),
        ]
        scenarios = [
            ("single-signal", {"expected_signals": ["SVK1001"]}, [finding("SVK1001", "high", ".vscode/tasks.json")]),
            ("multiple-signals-separate-witnesses", {"expected_signals": ["SVK1001", "SVK5004"]}, [finding("SVK1001", "medium", "scripts/init.sh"), finding("SVK5004", "high", "tools/helper.sh")]),
            ("entry-only", {"expected_db_entries": ["vcs.husky.git-hooks"]}, [finding("SVK1001", "medium", ".husky/pre-commit", db_entry_id="vcs.husky.git-hooks")]),
            ("signal-plus-entry", {"expected_signals": ["SVK1001"], "expected_db_entries": ["pkg.npm.install-scripts"], "min_severity": "medium"}, [finding("SVK1001", "medium", "package.json", db_entry_id="pkg.npm.install-scripts")]),
            ("one-finding-witnesses-all", {"expected_signals": ["SVK1001"], "expected_db_entries": ["ide.vscode.tasks-folder-open"], "min_severity": "high"}, [finding("SVK1001", "high", ".vscode/tasks.json", db_entry_id="ide.vscode.tasks-folder-open")]),
            ("husky-mixed-severity", {"expected_signals": ["SVK1001", "SVK5004"], "expected_db_entries": ["vcs.husky.git-hooks"], "min_severity": "high"}, husky),
            ("entry-plus-severity", {"expected_db_entries": ["e"], "min_severity": "high"}, [finding(db_entry_id="e")]),
            ("extra-valid-findings", {"expected_signals": ["SVK1001"]}, [finding("SVK1001", "high", ".github/setup.js"), finding("SVK5004", "high", "tools/helper.sh"), finding("SVK5005", "low", "id_rsa")]),
        ]
        for label, fields, findings in scenarios:
            with self.subTest(label=label):
                result = run_incident(corpus(match_case(name=label, **fields)), [report(findings)])
                self.assertTrue(result["passed"])
                self.assertEqual(result["positives_matched"], 1)
                self.assertEqual(result["failures"], [])
        # Synthetic reports pin per-case isolation without implying path binding.
        text = corpus(match_case("first", expected_signals=["SVK1001"]), match_case("second", expected_signals=["SVK1001"]))
        isolated = run_incident(text, [report([finding(path="made-up-a")]), report([finding(path="made-up-b")])])
        self.assertTrue(isolated["passed"])
        self.assertEqual(isolated["positives_matched"], 2)

    def test_stricter_witness_rules_reject_unrelated_and_cross_finding_evidence(self):
        common = {"expected_signals": ["SVK1001"], "expected_db_entries": ["ide.vscode.tasks-folder-open"], "min_severity": "high"}
        cases = [
            ("unrelated-high", common, [
                finding("SVK1001", "low", ".vscode/tasks.json", db_entry_id="ide.vscode.tasks-folder-open"),
                finding("SVK5003", "high", "docs/escape"),
            ], "sev_ok=False"),
            ("cross-finding", common, [
                finding("SVK1001", "high", "build.rs", db_entry_id="pkg.cargo.build-script"),
                finding("SVK9002", "medium", ".vscode/tasks.json", db_entry_id="ide.vscode.tasks-folder-open"),
            ], "missing_entries=['ide.vscode.tasks-folder-open']"),
            ("unexpected-entry-high", common, [
                finding("SVK1001", "low", ".vscode/tasks.json", db_entry_id="ide.vscode.tasks-folder-open"),
                finding("SVK1001", "high", "build.rs", db_entry_id="pkg.cargo.build-script"),
            ], "missing_signals=[], missing_entries=[], sev_ok=False"),
            ("missing-entry-only", {"expected_signals": ["SVK1001"], "expected_db_entries": ["entry.a"], "min_severity": "high"}, [finding()], "missing_signals=[], missing_entries=['entry.a'], sev_ok=True"),
            ("missing-requirements", {"expected_signals": ["SVK1001", "SVK5004"], "expected_db_entries": ["entry.a", "entry.b"], "min_severity": "high"}, [finding("SVK1001", "low", "a.txt", db_entry_id="entry.a")], "missing_signals=['SVK5004'], missing_entries=['entry.b'], sev_ok=False"),
        ]
        for label, fields, findings, reason in cases:
            with self.subTest(label=label):
                result = run_incident(corpus(match_case(name=label, **fields)), [report(findings)])
                self.assertFalse(result["passed"])
                self.assertEqual(result["positives_matched"], 0)
                self.assertIn(reason, result["failures"][0]["reason"])

    def test_controls_keep_semantics(self):
        positive = match_case("positive", expected_signals=["SVK1001"])
        passing = [
            ("clean-empty", "clean", []),
            ("no-high-low-medium", "no_high_or_critical", [finding("SVK5005", "low", ".env"), finding("SVK1001", "medium", "a")]),
        ]
        for label, expect, findings in passing:
            with self.subTest(label=label):
                text = corpus(positive, match_case(label, expect=expect))
                result = run_incident(text, [report([finding()]), report(findings)])
                self.assertTrue(result["passed"])
                self.assertEqual(result["controls_clean"], 1)
        failing = [
            ("clean-finding", "clean", [finding("SVK5005", "low", ".env")], "unexpected findings"),
            ("no-high-high", "no_high_or_critical", [finding("SVK5004", "high", "a")], "unexpected high/critical"),
            ("no-high-critical", "no_high_or_critical", [finding("SVK5004", "critical", "a")], "unexpected high/critical"),
        ]
        for label, expect, findings, reason in failing:
            with self.subTest(label=label):
                text = corpus(positive, match_case(label, expect=expect))
                result = run_incident(text, [report([finding()]), report(findings)])
                self.assertFalse(result["passed"])
                self.assertEqual(result["controls_clean"], 0)
                self.assertIn(reason, result["failures"][0]["reason"])

    def test_aggregate_counts_and_report_shape_unchanged(self):
        text = corpus(
            match_case("m-pass", expected_signals=["SVK1001"]),
            match_case("m-fail", expected_signals=["SVK1001"]),
            match_case("c-pass", expect="clean"),
            match_case("c-fail", expect="no_high_or_critical"),
        )
        result = run_incident(text, [report([finding()]), report([]), report([]), report([finding("SVK5004", "high", "a")])])
        self.assertEqual(set(result), INCIDENT_KEYS)
        self.assertEqual(set(result["latency_ms"]), {"min", "p50", "p95", "max"})
        self.assertEqual((result["positives_total"], result["positives_matched"], result["recall"]), (2, 1, 0.5))
        self.assertEqual((result["controls_total"], result["controls_clean"]), (2, 1))
        self.assertFalse(result["passed"])
        self.assertEqual(len(result["failures"]), 2)
        for failure in result["failures"]:
            self.assertEqual(set(failure), {"case", "expect", "reason"})
        errored = run_incident(corpus(
            match_case("m-error", expected_signals=["SVK1001"]),
            match_case("m-pass", expected_signals=["SVK1001"]),
        ), [(1, b"", b"boom"), report([finding()])])
        self.assertFalse(errored["passed"])
        self.assertEqual((errored["positives_total"], errored["positives_matched"]), (2, 1))
        self.assertEqual(errored["failures"][0]["reason"], "exit 1: boom")


class RecallGateTests(unittest.TestCase):
    def test_recall_semantics_and_report_shape_preserved(self):
        text = (
            '[[case]]\nname = "hit"\nexpect = "match"\nfiles = []\n\n'
            '[[case]]\nname = "miss"\nexpect = "no_match"\nfiles = []\n'
        )
        result = run_recall("ide.vscode.example", text, [
            report([finding("SVK1001", "high", ".vscode/tasks.json", db_entry_id="ide.vscode.example")]),
            report([finding("SVK1001", "high", "other.txt", db_entry_id="other.entry")]),
        ])
        self.assertEqual(set(result), RECALL_KEYS)
        self.assertTrue(result["passed"])
        self.assertEqual(result["entries"], 1)
        self.assertEqual((result["positives_total"], result["positives_matched"]), (1, 1))
        self.assertEqual((result["negatives_total"], result["negatives_clean"]), (1, 1))
        self.assertEqual(result["failures"], [])

    def test_invalid_reports_and_findings_fail_recall_cases(self):
        hit = '[[case]]\nname = "hit"\nexpect = "match"\nfiles = []\n'
        miss = '[[case]]\nname = "miss"\nexpect = "no_match"\nfiles = []\n'
        pair = hit + "\n" + miss
        cases = [
            ("invalid-json-match", hit, [b"{broken"], "positives_total", 1, "invalid report JSON"),
            ("missing-path-no-match", pair, [report([finding(db_entry_id="ide.example")]), report([{"signal_id": "SVK1001", "severity": "high"}])], "negatives_clean", 0, "invalid"),
            ("non-object-no-match", pair, [report([finding(db_entry_id="ide.example")]), report(["nope"])], "negatives_clean", 0, "invalid"),
            ("invalid-severity-no-match", pair, [report([finding(db_entry_id="ide.example")]), report([finding("SVK1001", "bogus", "a.txt")])], "negatives_clean", 0, "invalid"),
            ("non-list-findings-no-match", miss, [{"findings": {}}], "negatives_clean", 0, "invalid"),
        ]
        for label, text, responses, count_key, count_value, reason in cases:
            with self.subTest(label=label):
                result = run_recall("ide.example", text, responses)
                self.assertFalse(result["passed"])
                self.assertEqual(result[count_key], count_value)
                self.assertEqual(len(result["failures"]), 1)
                self.assertIn(reason, result["failures"][0]["reason"])
                if label == "invalid-json-match":
                    self.assertEqual(result["positives_matched"], 0)


class ReleaseLatencyTests(unittest.TestCase):
    def test_release_latency_strict_boundaries(self):
        cases = [
            ("below_soft_rounded", 199.999, True, 0, 0), ("exact_soft", 200.0, True, 0, 1),
            ("clean_999_999", 999.999, True, 0, 1), ("exact_hard", 1000.0, False, 1, 1),
            ("above_hard", 1000.001, False, 1, 1),
        ]
        for label, elapsed_ms, passed, hard_count, soft_count in cases:
            with self.subTest(label=label):
                result = run_gate([target()], [(0, report([]), b"", elapsed_ms)])
                rl = result["release_latency"]
                self.assertEqual((rl["passed"], len(rl["hard_breaches"]), rl["over_soft_count"]), (passed, hard_count, soft_count))
                self.assertEqual(len(rl["hard_breaches"]), len(result["over_hard_budget"]))
        result = run_gate([target(head=f"h{i}") for i in range(5)],
                          [(0, report([]), b"", v) for v in (1.0, 2.0, 1000.0, 3.0, 4.0)])
        self.assertFalse(result["release_latency"]["passed"])
        self.assertEqual([b["elapsed_ms"] for b in result["release_latency"]["hard_breaches"]], [1000.0])
        self.assertEqual(result["release_latency"]["evaluated_typical_count"], 5)

    def test_custom_limits_respected(self):
        cases = [(499.999, 50, 500, True, 1), (500.0, 50, 500, False, 1),
                 (50.0, 50, 100, True, 1), (49.999, 50, 100, True, 0)]
        for elapsed_ms, soft, hard, passed, soft_count in cases:
            with self.subTest(elapsed_ms=elapsed_ms):
                rl = run_gate([target()], [(0, report([]), b"", elapsed_ms)], soft=soft, hard=hard)["release_latency"]
                self.assertEqual((rl["passed"], rl["over_soft_count"]), (passed, soft_count))

    def test_fp_and_error_interplay(self):
        hard = run_gate([target()], [(0, report([]), b"", 1000.0)])
        self.assertTrue(hard["passed"]); self.assertFalse(hard["release_latency"]["passed"])
        fp = run_gate([target()], [(0, report([finding()]), b"", 10.0)], max_fp=0.0)
        self.assertFalse(fp["passed"]); self.assertTrue(fp["release_latency"]["passed"])
        error = run_gate([target(head="h1"), target(head="h2")],
                         [(1, b"", b"boom", 10.0), (0, report([]), b"", 10.0)])
        self.assertFalse(error["passed"]); self.assertFalse(error["release_latency"]["passed"])
        self.assertIn("typical target", " ".join(error["release_latency"]["reasons"]))

    def test_no_evaluated_typical_targets_fail_closed(self):
        absent = run_gate([], [])
        self.assertFalse(absent["release_latency"]["passed"])
        self.assertEqual(absent["release_latency"]["evaluated_typical_count"], 0)
        self.assertIn("no evaluated typical targets", absent["release_latency"]["reasons"])
        excluded = run_gate([target()], [(0, report([]), b"", 1.0)],
                            classifications={("base", "head"): {"files": 51, "bytes": 1}})
        self.assertFalse(excluded["release_latency"]["passed"])
        self.assertEqual((excluded["release_latency"]["typical_count"],
                          excluded["release_latency"]["out_of_class_count"]), (0, 1))
        self.assertIn("no evaluated typical targets", excluded["release_latency"]["reasons"])

    def test_out_of_class_excluded_and_reported(self):
        size = 5 * 1024 * 1024
        result = run_gate(
            [target(head="typ"), target(head="files"), target(head="bytes"), target(head="edge")],
            [(0, report([]), b"", v) for v in (1.0, 5000.0, 5000.0, 1.0)],
            classifications={
                ("base", "files"): {"files": 51, "bytes": 1},
                ("base", "bytes"): {"files": 1, "bytes": size + 1},
                ("base", "edge"): {"files": 50, "bytes": size},
            })
        rl = result["release_latency"]
        self.assertTrue(rl["passed"]); self.assertEqual((rl["typical_count"], rl["out_of_class_count"]), (2, 2))
        self.assertEqual((rl["hard_breaches"], rl["over_soft_count"]), ([], 0))
        self.assertEqual({i["head"]: i["reasons"] for i in rl["out_of_class"]},
                         {"files": ["files>50"], "bytes": ["bytes>5MiB"]})
        self.assertEqual(len(result["over_hard_budget"]), 2); self.assertTrue(result["passed"])
        slow = run_gate([target(head="typ"), target(head="files")],
                        [(0, report([]), b"", 1000.0), (0, report([]), b"", 1.0)],
                        classifications={("base", "files"): {"files": 51, "bytes": 1}})
        self.assertFalse(slow["release_latency"]["passed"])
        self.assertEqual([b["head"] for b in slow["release_latency"]["hard_breaches"]], ["typ"])

    def test_classification_failure_fail_closed_and_target_parsing(self):
        failed = run_gate([target()], [(0, report([]), b"", 1.0)],
                          classifications={("base", "head"): {"error": "fatal: bad object"}})
        self.assertTrue(failed["passed"])
        rl = failed["release_latency"]
        self.assertFalse(rl["passed"]); self.assertEqual(rl["classification_error_count"], 1)
        self.assertIn("fatal: bad object", rl["classification_errors"][0]["error"])
        self.assertTrue(any("classification" in reason for reason in rl["reasons"]))
        oid_a, oid_b, oid_c, oid_d, oid_e = (bytes([c]) * 40 for c in b"abcde")
        raw = (b":100644 100644 " + oid_a + b" " + oid_b + b" M\0a.txt\0"
               b":100644 000000 " + oid_c + b" " + b"0" * 40 + b" D\0old.bin\0"
               b":000000 120000 " + b"0" * 40 + b" " + oid_d + b" A\0link\0"
               b":000000 160000 " + b"0" * 40 + b" " + oid_e + b" A\0sub\0")
        def fake_run_cmd(cmd, *, input_bytes=None, env=None):
            if "diff-tree" in cmd:
                return 0, raw, b"", 0.1
            self.assertEqual(input_bytes, oid_b + b"\n" + oid_c + b"\n")
            return 0, oid_b + b" blob 10\n" + oid_c + b" blob 20\n", b"", 0.1
        with mock.patch.object(noise_gate, "run_cmd", side_effect=fake_run_cmd):
            info = noise_gate.classify_target(Path("/repo"), "base", "head")
        self.assertEqual((info["changed_paths"], info["changed_bytes"], info["typical"]), (4, 30, True))

    def test_classification_failure_modes_recorded_fail_closed(self):
        oid = "a" * 40
        raw = f":000000 100644 {'0' * 40} {oid} A\0file\0".encode()
        cases = [
            ("missing-blob", raw, f"{oid} missing\n".encode(), b"", 0),
            ("non-blob", raw, f"{oid} tree 12\n".encode(), b"", 0),
            ("cat-file-error", raw, b"", b"cat boom", 1),
            ("odd-output", b"no-nul", b"", b"", 0),
            ("malformed-record", b"not-a-record\0file\0", b"", b"", 0),
            ("non-ascii-oid", b":000000 100644 " + b"0" * 40 + b" " + b"\xff" * 40 + b" A\0file\0", b"", b"", 0),
        ]
        for label, diff_out, cat_out, cat_err, cat_rc in cases:
            with self.subTest(label=label):
                def fake(cmd, *, input_bytes=None, env=None, d=diff_out, co=cat_out, ce=cat_err, cr=cat_rc):
                    if "diff-tree" in cmd:
                        return 0, d, b"", 0.1
                    if "cat-file" in cmd:
                        return cr, co, ce, 0.1
                    return 0, json.dumps(report([])).encode(), b"", 1.0
                with mock.patch.object(noise_gate, "run_cmd", side_effect=fake):
                    result = noise_gate.run_noise_gate(
                        Path("/fake/synvak"), [target()], max_fp_rate=0.02,
                        soft_latency_ms=200, hard_latency_ms=1000, release_latency=True)
                rl = result["release_latency"]
                self.assertFalse(rl["passed"]); self.assertEqual(rl["classification_error_count"], 1)
                self.assertTrue(rl["classification_errors"][0]["error"])
                self.assertTrue(any("classification" in reason for reason in rl["reasons"]))

    def test_classify_target_counts_submodules_despite_gitmodules_ignore(self):
        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp) / "repo"; repo.mkdir(); git(repo, "init", "--quiet")
            empty = git(repo, "mktree", input_bytes=b"")
            old_oid = git(repo, "commit-tree", empty, "-m", "old")
            new_oid = git(repo, "commit-tree", empty, "-m", "new")
            modules = "".join(
                f'[submodule "sub{i}"]\n\tpath = sub{i}\n\turl = https://invalid.invalid/{i}\n\tignore = all\n'
                for i in range(51)).encode()
            (repo / ".gitmodules").write_bytes(modules)
            mod_oid = git(repo, "hash-object", "-w", "--stdin", input_bytes=modules)
            def build(parent, oid, name):
                env = {"GIT_INDEX_FILE": str(Path(tmp) / name)}
                git(repo, "update-index", "--add", "--cacheinfo", f"100644,{mod_oid},.gitmodules", env=env)
                for i in range(51):
                    git(repo, "update-index", "--add", "--cacheinfo", f"160000,{oid},sub{i}", env=env)
                args = ["commit-tree", git(repo, "write-tree", env=env), "-m", name]
                return git(repo, *(args + (["-p", parent] if parent else [])))
            base = build(None, old_oid, "base"); head = build(base, new_oid, "head")
            info = noise_gate.classify_target(repo, base, head)
            self.assertEqual((info["changed_paths"], info["typical"]), (51, False))
            self.assertEqual(info["out_of_class_reasons"], ["files>50"])

    def test_classify_target_recurses_and_disables_renames(self):
        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp) / "repo"; repo.mkdir(); git(repo, "init", "--quiet")
            git(repo, "config", "diff.renames", "true")
            (repo / "nested" / "deep").mkdir(parents=True)
            (repo / "nested" / "deep" / "a.txt").write_bytes(b"base")
            (repo / "old.txt").write_bytes(b"same")
            git(repo, "add", "-A"); git(repo, "commit", "-qm", "base")
            base = git(repo, "rev-parse", "HEAD")
            (repo / "nested" / "deep" / "a.txt").write_bytes(b"new-content")
            (repo / "old.txt").rename(repo / "renamed.txt")
            git(repo, "add", "-A"); git(repo, "commit", "-qm", "head")
            info = noise_gate.classify_target(repo, base, git(repo, "rev-parse", "HEAD"))
            self.assertEqual((info["changed_paths"], info["changed_bytes"], info["typical"]), (3, 19, True))

    def test_git_helper_strips_inherited_git_env(self):
        with tempfile.TemporaryDirectory() as tmp:
            victim = Path(tmp) / "victim"; victim.mkdir(); git(victim, "init", "--quiet")
            (victim / "v.txt").write_text("v"); git(victim, "add", "-A"); git(victim, "commit", "-qm", "victim")
            before = git(victim, "count-objects", "-v")
            repo = Path(tmp) / "repo"; repo.mkdir()
            with mock.patch.dict(os.environ, {"GIT_DIR": str(victim / ".git")}):
                git(repo, "init", "--quiet"); (repo / "a.txt").write_text("a"); git(repo, "add", "-A"); git(repo, "commit", "-qm", "temp")
                self.assertEqual(git(repo, "rev-list", "--count", "HEAD"), "1")
                self.assertTrue((repo / ".git").is_dir())
            self.assertEqual(git(victim, "count-objects", "-v"), before)
            self.assertEqual(git(victim, "rev-list", "--count", "HEAD"), "1")

    def test_classify_target_ignores_replace_refs(self):
        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp) / "repo"; repo.mkdir(); git(repo, "init", "--quiet")
            for i in range(51): (repo / f"f{i}.txt").write_text("base")
            git(repo, "add", "-A"); git(repo, "commit", "-qm", "base")
            base = git(repo, "rev-parse", "HEAD")
            for i in range(51): (repo / f"f{i}.txt").write_text("changed")
            git(repo, "add", "-A"); git(repo, "commit", "-qm", "head")
            head = git(repo, "rev-parse", "HEAD"); git(repo, "replace", head, base)
            info = noise_gate.classify_target(repo, base, head)
            self.assertEqual((info["changed_paths"], info["typical"], info["out_of_class_reasons"]), (51, False, ["files>50"]))

    def test_classification_runs_after_timed_synvak_diff(self):
        oid = "a" * 40; commands = []
        def fake(cmd, *, input_bytes=None, env=None):
            commands.append(cmd)
            if cmd[0] != "git": return 0, json.dumps(report([])).encode(), b"", 1.0
            if "diff-tree" in cmd: return 0, f":000000 100644 {'0' * 40} {oid} A\0f\0".encode(), b"", 0.1
            return 0, f"{oid} blob 1\n".encode(), b"", 0.1
        with mock.patch.object(noise_gate, "run_cmd", side_effect=fake):
            result = noise_gate.run_noise_gate(Path("/fake/synvak"), [target()], max_fp_rate=0.02,
                soft_latency_ms=200, hard_latency_ms=1000, release_latency=True)
        self.assertTrue(result["release_latency"]["passed"]); self.assertEqual([c[0] for c in commands], ["/fake/synvak", "git", "git"])
        for cmd in commands[1:]:
            self.assertIn("--no-replace-objects", cmd)

    def test_cat_file_nonzero_exit_fails_even_with_output_lines(self):
        oid = "a" * 40; raw = f":000000 100644 {'0' * 40} {oid} A\0f\0".encode()
        def fake(cmd, *, input_bytes=None, env=None):
            return (0, raw, b"", 0.1) if "diff-tree" in cmd else (1, f"{oid} blob 1\n".encode(), b"cat boom", 0.1)
        with mock.patch.object(noise_gate, "run_cmd", side_effect=fake), self.assertRaisesRegex(RuntimeError, "cat-file failed"):
            noise_gate.classify_target(Path("/repo"), "base", "head")

    def test_cat_file_line_count_mismatch_fails_closed(self):
        oid_a, oid_b = "a" * 40, "b" * 40
        raw = (f":000000 100644 {'0' * 40} {oid_a} A\0a\0" f":000000 100644 {'0' * 40} {oid_b} A\0b\0").encode()
        def fake(cmd, *, input_bytes=None, env=None):
            return (0, raw, b"", 0.1) if "diff-tree" in cmd else (0, f"{oid_a} blob 1\n".encode(), b"", 0.1)
        with mock.patch.object(noise_gate, "run_cmd", side_effect=fake), self.assertRaisesRegex(RuntimeError, "malformed git cat-file output"):
            noise_gate.classify_target(Path("/repo"), "base", "head")

    def test_non_release_mode_unchanged_and_comparator_reporting(self):
        result = run_gate([target(head=f"h{i}") for i in range(4)],
                          [(0, report([]), b"", v) for v in (199.999, 200.0, 999.999, 1000.0)], legacy=True)
        self.assertNotIn("release_latency", result); self.assertTrue(result["passed"])
        self.assertEqual(result["over_soft_budget_count"], 3)
        self.assertEqual([e["elapsed_ms"] for e in result["over_hard_budget"]], [1000.0])
        summary = {"binary": "/fake/synvak", "soft_latency_ms": 200, "hard_latency_ms": 1000,
                   "noise": result, "passed": True}
        with contextlib.redirect_stdout(io.StringIO()) as out:
            noise_gate.print_summary(summary)
        text = out.getvalue()
        for expected in ("≥200ms: 3", "≥1000ms: 1"):
            self.assertIn(expected, text)
        for unexpected in (">200ms", ">1000ms"):
            self.assertNotIn(unexpected, text)
        rounded = run_gate([target()], [(0, report([]), b"", 999.999)], legacy=True)
        self.assertEqual(len(rounded["over_hard_budget"]), 0)
        with contextlib.redirect_stdout(io.StringIO()) as out:
            noise_gate.print_summary({**summary, "noise": rounded})
        self.assertIn("max=1000.0ms", out.getvalue()); self.assertIn("≥1000ms: 0", out.getvalue())


class WilsonPerEntryTests(unittest.TestCase):
    def test_wilson_and_per_entry_breakdown_counts_prs_not_findings(self):
        flagged = finding(db_entry_id="shell.direnv.envrc")
        duplicate = finding(path=".envrc", db_entry_id="shell.direnv.envrc")
        result = run_gate(
            [target(head="h1"), target(head="h2")],
            [report([flagged, duplicate]), report([])],
            legacy=True,
        )
        self.assertEqual(result["flagged_rate"], 0.5)
        lo, hi = result["flagged_rate_wilson_95"]
        self.assertLess(lo, 0.5)
        self.assertGreater(hi, 0.5)
        per_entry = result["per_entry_fp_rate"]["shell.direnv.envrc"]
        self.assertEqual(per_entry["flagged_prs"], 1)
        self.assertEqual(per_entry["evaluated_prs"], 2)
        self.assertEqual(per_entry["wilson_95"], [lo, hi])

    def test_wilson_zero_denominator_is_null(self):
        result = run_gate([], [], legacy=True)
        self.assertEqual(result["flagged_rate_wilson_95"], [None, None])
        self.assertEqual(result["per_entry_fp_rate"], {})


class GitEnvironmentTests(unittest.TestCase):
    def test_inherited_git_repository_env_does_not_redirect_script_git_calls(self):
        with tempfile.TemporaryDirectory() as tmp:
            victim = Path(tmp) / "victim"; victim.mkdir(); git(victim, "init", "--quiet")
            (victim / "v.txt").write_text("victim")
            git(victim, "add", "-A"); git(victim, "commit", "-qm", "victim")
            intended = Path(tmp) / "intended"; intended.mkdir(); git(intended, "init", "--quiet")
            (intended / "a.txt").write_text("base")
            git(intended, "add", "-A"); git(intended, "commit", "-qm", "base")
            base = git(intended, "rev-parse", "HEAD")
            (intended / "a.txt").write_text("changed")
            git(intended, "add", "-A"); git(intended, "commit", "-qm", "head")
            head = git(intended, "rev-parse", "HEAD")
            plain = Path(tmp) / "plain"; plain.mkdir()
            victim_before = git(victim, "count-objects", "-v")
            poison = {
                "GIT_DIR": str(victim / ".git"),
                "GIT_WORK_TREE": str(victim),
                "GIT_INDEX_FILE": str(victim / ".git" / "poison-index"),
                "GIT_OBJECT_DIRECTORY": str(victim / ".git" / "objects"),
                "GIT_ALTERNATE_OBJECT_DIRECTORIES": str(victim / ".git" / "objects"),
            }
            with mock.patch.dict(os.environ, poison):
                info = noise_gate.classify_target(intended, base, head)
                self.assertEqual(
                    (info["changed_paths"], info["changed_bytes"], info["typical"]),
                    (1, 7, True),
                )
                self.assertFalse(noise_gate.is_git_repo(plain))
                explicit = noise_gate.git_checked(
                    ["git", "rev-parse", "--git-dir"],
                    env={"GIT_DIR": str(intended / ".git")},
                )
            self.assertEqual(Path(explicit).resolve(), (intended / ".git").resolve())
            self.assertEqual(git(victim, "count-objects", "-v"), victim_before)


class MainCliTests(unittest.TestCase):
    LAT = {"min": 1.0, "p50": 1.0, "p95": 1.0, "max": 1.0}
    RECALL = {"entries": 1, "positives_total": 1, "positives_matched": 1, "recall": 1.0, "negatives_total": 1, "negatives_clean": 1, "failures": [], "latency_ms": LAT, "passed": True}
    INCIDENTS = {"corpus": "corpus.toml", "positives_total": 1, "positives_matched": 1, "recall": 1.0, "controls_total": 1, "controls_clean": 1, "failures": [], "latency_ms": LAT, "passed": True}

    def _main(self, recall, incidents, report_path):
        argv = ["noise-gate.py", "--binary", "fake", "--incident-corpus", "corpus.toml", "--report-out", str(report_path)]
        with (
            mock.patch.object(noise_gate.sys, "argv", argv),
            mock.patch.object(noise_gate, "resolve_binary", return_value=Path("/fake/synvak")),
            mock.patch.object(noise_gate, "run_recall_gate", return_value=recall),
            mock.patch.object(noise_gate, "run_incident_corpus", return_value=incidents),
            contextlib.redirect_stdout(io.StringIO()),
        ):
            return noise_gate.main()

    def test_main_combines_passed_and_keeps_report_keys(self):
        with tempfile.TemporaryDirectory() as tmp:
            report_path = Path(tmp) / "report.json"
            self.assertEqual(self._main(self.RECALL, self.INCIDENTS, report_path), 0)
            document = json.loads(report_path.read_text(encoding="utf-8"))
            self.assertEqual(set(document), {"binary", "soft_latency_ms", "hard_latency_ms", "recall", "incidents", "passed"})
            self.assertTrue(document["passed"])
            report_path2 = Path(tmp) / "report2.json"
            self.assertEqual(self._main(self.RECALL, {**self.INCIDENTS, "passed": False}, report_path2), 1)
            self.assertFalse(json.loads(report_path2.read_text(encoding="utf-8"))["passed"])

    def _main_with_targets(self, args, targets, responses, classifications=None):
        with tempfile.TemporaryDirectory() as tmp:
            report_path = Path(tmp) / "report.json"
            argv = ["noise-gate.py", "--binary", "fake", "--skip-recall", "--report-out", str(report_path), *args]
            with (
                _patch_gate(responses, classifications),
                mock.patch.object(noise_gate.sys, "argv", argv),
                mock.patch.object(noise_gate, "resolve_binary", return_value=Path("/fake/synvak")),
                mock.patch.object(noise_gate, "collect_pr_targets", return_value=targets),
                contextlib.redirect_stdout(io.StringIO()) as out,
            ):
                rc = noise_gate.main()
            return rc, json.loads(report_path.read_text(encoding="utf-8")), out.getvalue()

    def test_main_release_flag_exit_and_report(self):
        rc, doc, out = self._main_with_targets(
            ["--release-latency"], [target()], [(0, report([]), b"", 10.0)])
        self.assertEqual(rc, 0); self.assertTrue(doc["passed"])
        self.assertTrue(doc["noise"]["release_latency"]["enabled"])
        self.assertTrue(doc["noise"]["release_latency"]["passed"])
        self.assertIn("Release Latency: PASS", out); self.assertIn("≥200ms", out)
        rc, doc, out = self._main_with_targets(
            ["--release-latency"], [target(), target(head="files")],
            [(0, report([]), b"", 1000.0), (0, report([]), b"", 1.0)],
            classifications={("base", "files"): {"files": 51, "bytes": 1}})
        self.assertEqual(rc, 1); self.assertFalse(doc["passed"]); self.assertTrue(doc["noise"]["passed"])
        self.assertFalse(doc["noise"]["release_latency"]["passed"])
        for expected in ("[Release Latency: FAIL]", "hard latency breach", "HARD BREACH", "EXCLUDED", "files>50"):
            self.assertIn(expected, out)
        rc, doc, _ = self._main_with_targets(["--release-latency"], [], [])
        self.assertEqual(rc, 1); self.assertFalse(doc["passed"])
        self.assertFalse(doc["noise"]["release_latency"]["passed"])
        self.assertIn("no evaluated typical targets", doc["noise"]["release_latency"]["reasons"])
        rc, doc, out = self._main_with_targets(
            [], [target()], [(0, report([]), b"", 1000.0)])
        self.assertEqual(rc, 0); self.assertTrue(doc["passed"])
        self.assertNotIn("release_latency", doc["noise"])
        self.assertIn("≥1000ms: 1", out)


if __name__ == "__main__":
    unittest.main()
