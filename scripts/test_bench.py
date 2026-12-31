#!/usr/bin/env python3
"""Unit tests for bench.py pure statistics/parsing helpers (stdlib only)."""

import importlib.util
import json
import subprocess
import sys
import types
import tempfile
import unittest
from pathlib import Path

_spec = importlib.util.spec_from_file_location(
    "bench", Path(__file__).with_name("bench.py")
)
assert _spec is not None and _spec.loader is not None
bench = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(bench)


class SummarizeRunsTest(unittest.TestCase):
    def test_median_mad_p95_and_outliers(self):
        tight = [
            {"wall_ms": 10.0, "rss_kib": 1000, "user_ms": 8.0, "system_ms": 2.0},
            {"wall_ms": 11.0, "rss_kib": 1100, "user_ms": 9.0, "system_ms": 2.0},
            {"wall_ms": 12.0, "rss_kib": 1200, "user_ms": 10.0, "system_ms": 2.0},
            {"wall_ms": 11.0, "rss_kib": 1100, "user_ms": 9.0, "system_ms": 2.0},
        ]
        runs = tight * 2 + [
            {"wall_ms": 10.0, "rss_kib": 1000, "user_ms": 8.0, "system_ms": 2.0},
            {"wall_ms": 200.0, "rss_kib": 9000, "user_ms": 190.0, "system_ms": 5.0},
        ]
        stats = bench.summarize_runs(runs)
        self.assertEqual(stats["wall_ms"]["median"], 11.0)
        self.assertEqual(stats["wall_ms"]["min"], 10.0)
        self.assertEqual(stats["wall_ms"]["max"], 200.0)
        self.assertEqual(stats["wall_ms"]["mad"], 1.0)
        self.assertEqual(stats["wall_ms"]["p95"], 200.0)
        self.assertEqual(stats["rss_kib"]["median"], 1100)
        self.assertEqual(stats["outliers_wall"], [9])

    def test_empty_runs_rejected(self):
        with self.assertRaises(ValueError):
            bench.summarize_runs([])


class Wait4SupportTest(unittest.TestCase):
    def test_module_without_wait4_is_rejected(self):
        self.assertFalse(bench.wait4_supported(types.SimpleNamespace()))

    def test_current_platform_support_is_detected(self):
        import os

        self.assertEqual(bench.wait4_supported(), hasattr(os, "wait4"))


class WilsonIntervalTest(unittest.TestCase):
    def test_zero_denominator_is_none(self):
        self.assertEqual(bench.wilson_interval(0, 0), (None, None))

    def test_zero_fp_100_cases_cannot_certify_two_percent(self):
        lo, hi = bench.wilson_interval(0, 100)
        self.assertEqual(lo, 0.0)
        self.assertGreater(hi, 0.02)  # upper bound ~3.7%: n=100 too small

    def test_zero_fp_two_sided_wilson_needs_189_cases_for_two_percent(self):
        # Two-sided 95% Wilson upper bound at 0/n is z^2/(n+z^2): 149 cases
        # (the one-sided bound) gives ~2.51%; 200 cases certify <= 2%.
        _, hi_149 = bench.wilson_interval(0, 149)
        self.assertGreater(hi_149, 0.02)
        lo, hi = bench.wilson_interval(0, 200)
        self.assertEqual(lo, 0.0)
        self.assertLessEqual(hi, 0.02)

    def test_interval_brackets_rate(self):
        lo, hi = bench.wilson_interval(1, 100)
        self.assertLessEqual(lo, 0.01)
        self.assertGreaterEqual(hi, 0.01)


class TukeyOutliersTest(unittest.TestCase):
    def test_no_outliers_in_tight_cluster(self):
        self.assertEqual(bench.tukey_outliers([10.0, 11.0, 12.0, 11.0, 10.0]), [])

    def test_too_few_values(self):
        self.assertEqual(bench.tukey_outliers([1.0, 100.0]), [])


class ParseReportTest(unittest.TestCase):
    def test_counts_by_signal_and_entry_with_svk9_separated(self):
        payload = {
            "engine_version": "0.2.1",
            "scope": {"files_scanned": 3, "files_skipped": 1},
            "summary": {"total": 3},
            "findings": [
                {"signal_id": "SVK1001", "db_entry_id": "shell.envrc"},
                {"signal_id": "SVK1001", "db_entry_id": "shell.envrc"},
                {"signal_id": "SVK9002", "db_entry_id": None},
            ],
        }
        parsed = bench.parse_report(json.dumps(payload).encode())
        self.assertEqual(parsed["findings_total"], 3)
        self.assertEqual(parsed["incomplete_svk9"], 1)
        self.assertEqual(parsed["by_signal_entry"], {"SVK1001|shell.envrc": 2})
        self.assertEqual(parsed["files_scanned"], 3)
        self.assertEqual(parsed["files_skipped"], 1)
        self.assertEqual(len(parsed["output_sha256"]), 64)

    def test_invalid_json_rejected(self):
        with self.assertRaises(ValueError):
            bench.parse_report(b"not json")


class InterleavedOrderTest(unittest.TestCase):
    def test_deterministic_per_seed_and_balanced(self):
        first = bench.interleaved_order(6, seed=42)
        second = bench.interleaved_order(6, seed=42)
        self.assertEqual(first, second)
        self.assertEqual(len(first), 12)
        self.assertEqual(first.count("candidate"), 6)
        self.assertEqual(first.count("baseline"), 6)
        for index in range(0, 12, 2):
            self.assertEqual(sorted(first[index : index + 2]), ["baseline", "candidate"])


class SyntheticScenarioTest(unittest.TestCase):
    """Each scenario builds deterministically and carries its marker paths."""

    def _tree(self, scenario: str) -> str:
        script = Path(__file__).with_name("make-synthetic-repo.py")
        with tempfile.TemporaryDirectory(prefix="synvak-scenario-") as tmp:
            repo = str(Path(tmp) / scenario)
            subprocess.run(
                [sys.executable, str(script), repo, "--files", "300",
                 "--scenario", scenario],
                check=True, capture_output=True, text=True,
            )
            out = subprocess.run(
                ["git", "-C", repo, "ls-tree", "-r", "HEAD"],
                check=True, capture_output=True, text=True,
            ).stdout
            return out

    def test_uniform_has_fixed_catalog(self):
        tree = self._tree("uniform")
        self.assertIn("\t.envrc", tree)
        self.assertIn("\t.vscode/tasks.json", tree)

    def test_catalog_heavy_has_service_catalogs(self):
        tree = self._tree("catalog-heavy")
        self.assertGreaterEqual(tree.count("svc"), 100)

    def test_padding_sorts_before_moved_catalog(self):
        tree = self._tree("padding")
        self.assertIn("!pad000000.txt", tree)
        self.assertIn("\tzzz/.envrc", tree)

    def test_symlink_scenario_projects_payload(self):
        tree = self._tree("symlink")
        self.assertIn("120000 blob", tree.split("linkdir")[0][-80:])
        self.assertIn("\tpayload/.vscode/tasks.json", tree)


if __name__ == "__main__":
    unittest.main()
