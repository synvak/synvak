"""Stdlib tests for scripts/noise-gate.py evaluation logic (FIX-02)."""

from __future__ import annotations

import contextlib
import importlib.util
import io
import json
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
    rc, out, err = response
    if isinstance(out, dict):
        out = json.dumps(out)
    if isinstance(out, str):
        out = out.encode()
    if isinstance(err, str):
        err = err.encode()
    return int(rc), out, err, 1.0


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


if __name__ == "__main__":
    unittest.main()
