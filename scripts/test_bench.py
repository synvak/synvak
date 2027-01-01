#!/usr/bin/env python3
"""Unit tests for bench.py pure statistics/parsing helpers (stdlib only)."""

import contextlib
import importlib.util
import io
import json
import os
import shutil
import signal
import subprocess
import sys
import tempfile
import time
import types
import unittest
from pathlib import Path
from unittest import mock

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

    def test_rss_floor_stats_included_only_when_every_run_has_floor(self):
        runs = [
            {"wall_ms": 10.0, "rss_kib": 30000, "user_ms": 1.0, "system_ms": 1.0,
             "rss_floor_kib": 20000, "rss_exact": True},
            {"wall_ms": 11.0, "rss_kib": 19000, "user_ms": 1.0, "system_ms": 1.0,
             "rss_floor_kib": 21000, "rss_exact": False},
        ]
        stats = bench.summarize_runs(runs)
        self.assertEqual(stats["rss_floor_kib"]["median"], 20500)
        self.assertIsInstance(stats["rss_floor_kib"]["min"], int)
        self.assertEqual(stats["rss_exact_runs"], 1)
        self.assertIs(stats["rss_all_exact"], False)
        legacy_run = {
            "wall_ms": 10.0, "rss_kib": 30000, "user_ms": 1.0, "system_ms": 1.0,
        }
        legacy = bench.summarize_runs([legacy_run])
        self.assertNotIn("rss_floor_kib", legacy)
        self.assertNotIn("rss_all_exact", legacy)


class ResolveBinaryTest(unittest.TestCase):
    def test_rejects_non_executable_temp_file(self):
        with tempfile.TemporaryDirectory() as tmp:
            fake = Path(tmp) / "synvak"
            fake.write_text("#!/bin/sh\n")
            fake.chmod(0o644)
            with self.assertRaises(ValueError):
                bench.resolve_binary(str(fake))


class Wait4SupportTest(unittest.TestCase):
    def test_module_without_wait4_is_rejected(self):
        self.assertFalse(bench.wait4_supported(types.SimpleNamespace()))

    def test_current_platform_support_is_detected(self):
        import os

        self.assertEqual(bench.wait4_supported(), hasattr(os, "wait4"))


class ExactLauncherTest(unittest.TestCase):
    def test_launcher_reports_child_rss_below_harness_ballast(self):
        if not hasattr(os, "wait4") or shutil.which("cc") is None:
            self.skipTest("needs wait4 and a C compiler")
        ballast = bytearray(200 << 20)
        launcher = bench.build_launcher()
        sample, _ = bench.run_once(["/bin/true"], timeout_s=10.0, launcher=launcher)
        self.assertEqual(sample["rss_mode"], "launcher")
        self.assertTrue(sample["rss_exact"])
        self.assertEqual(sample["exit_code"], 0)
        self.assertLess(sample["rss_kib"], 50 * 1024)
        self.assertEqual(len(ballast), 200 << 20)


@unittest.skipUnless(hasattr(os, "wait4") and shutil.which("cc"), "needs wait4 and cc")
class LauncherHardeningTest(unittest.TestCase):
    def _script(self, tmp, name, body):
        path = Path(tmp) / name
        path.write_text(body, encoding="utf-8")
        path.chmod(0o755)
        return path

    def test_corrupt_metrics_fall_back_to_floor(self):
        cases = (b"", b"12 3", b"1234 56 7", b"-5 -1 -1 0\n",
                 b"\xff\xfe 1 2 3\n", b"9" * 400 + b" 1 1 0\n",
                 b"1 " + b"9" * 400 + b" 1 0\n")
        for raw in cases:
            with self.subTest(raw=raw[:12]), tempfile.TemporaryDirectory() as tmp:
                (Path(tmp) / "m").write_bytes(raw)
                fake = self._script(tmp, "l", f'#!/bin/sh\ncat {tmp}/m > "$BENCH_METRICS"\n')
                sample, _ = bench.run_once(["/bin/true"], 10.0, launcher=fake)
                self.assertEqual(sample["rss_mode"], "wait4-floor")

    def test_launcher_never_falls_back_to_shell(self):
        with tempfile.TemporaryDirectory() as tmp:
            target = self._script(tmp, "t", "echo '{\"findings\":[]}'\n")
            sample, data = bench.run_once(
                [str(target)], 10.0, launcher=bench.build_launcher())
            self.assertEqual(sample["exit_code"], 127)
            self.assertEqual(data, b"")

    def _metrics_sample(self, raw):
        with tempfile.TemporaryDirectory() as tmp:
            (Path(tmp) / "m").write_bytes(raw)
            fake = self._script(tmp, "l", f'#!/bin/sh\ncat {tmp}/m > "$BENCH_METRICS"\n')
            return bench.run_once(["/bin/true"], 10.0, launcher=fake)[0]

    def test_non_ascii_digits_fall_back(self):
        sample = self._metrics_sample("\u00b2 1 1 0\n".encode())
        self.assertEqual(sample["rss_mode"], "wait4-floor")

    def test_darwin_byte_units_stay_exact(self):
        with mock.patch.object(bench.sys, "platform", "darwin"):
            sample = self._metrics_sample(b"41943040 2000 1000 0\n")
        self.assertEqual(sample["rss_mode"], "launcher")
        self.assertEqual(sample["rss_kib"], 40960)

    def test_interrupt_kills_child(self):
        with tempfile.TemporaryDirectory() as tmp:
            pid_file = Path(tmp) / "pid"
            target = self._script(
                tmp, "t", f"#!/bin/sh\necho $$ > {pid_file}\nexec sleep 20\n")
            real_wait = bench.threading.Event.wait

            def interrupt(event, timeout=None):
                if timeout != 15.0:
                    return real_wait(event, timeout)
                while not (pid_file.exists() and pid_file.read_text().strip()):
                    time.sleep(0.02)
                raise KeyboardInterrupt

            with mock.patch.object(bench.threading.Event, "wait", interrupt), \
                    self.assertRaises(KeyboardInterrupt):
                bench.run_once([str(target)], 15.0)
            pid = int(pid_file.read_text())
            for _ in range(40):
                try:
                    os.kill(pid, 0)
                except ProcessLookupError:
                    return
                time.sleep(0.05)
            os.kill(pid, 9)
            self.fail("child survived KeyboardInterrupt")

    def test_normal_exit_sweeps_background_grandchildren(self):
        with tempfile.TemporaryDirectory() as tmp:
            pid_file = Path(tmp) / "pid"
            target = self._script(
                tmp, "t", f"#!/bin/sh\nsleep 30 & echo $! > {pid_file}\nexit 0\n")
            sample, _ = bench.run_once([str(target)], 10.0)
            self.assertEqual(sample["exit_code"], 0)
            pid = int(pid_file.read_text())
            for _ in range(40):
                try:
                    os.kill(pid, 0)
                except ProcessLookupError:
                    return
                time.sleep(0.05)
            os.kill(pid, 9)
            self.fail("background grandchild survived normal exit")


class LaunchFailureTest(unittest.TestCase):
    def _main(self, body: str, *extra: str) -> int:
        with tempfile.TemporaryDirectory() as tmp:
            binary = Path(tmp) / "fake"
            binary.write_text(body, encoding="utf-8")
            binary.chmod(0o755)
            argv = ["bench.py", "--binary", str(binary), "--repo", tmp,
                    "--runs", "1", *extra]
            with mock.patch.object(sys, "argv", argv), \
                 contextlib.redirect_stderr(io.StringIO()), \
                 contextlib.redirect_stdout(io.StringIO()):
                try:
                    return bench.main()
                except SystemExit as exc:
                    return int(exc.code)

    def test_unrunnable_or_malformed_binary_exits_two(self):
        for body in ("not a binary\n", "#!/nonexistent/interp\n",
                     "#!/bin/sh\necho '[]'\n"):
            with self.subTest(body=body):
                self.assertEqual(self._main(body), 2)

    def test_wrongly_typed_report_fields_exit_two(self):
        for doc in ('{"findings":5}', '{"scope":[1]}', '{"scope":[]}', '{}'):
            with self.subTest(doc=doc):
                self.assertEqual(self._main(f"#!/bin/sh\necho '{doc}'\n"), 2)

    def test_non_finite_timeout_exits_two(self):
        for value in ("nan", "inf", "1e10"):
            with self.subTest(value=value):
                self.assertEqual(self._main(
                    "#!/bin/sh\necho '{\"findings\":[]}'\n", "--timeout-seconds", value), 2)

    def test_non_utf8_version_output_is_tolerated(self):
        self.assertEqual(self._main(
            "#!/bin/sh\nif [ \"$1\" = --version ]; then "
            "printf '\\377\\376'; else echo '{\"findings\":[]}'; fi\n"), 0)

    def test_timeout_upper_bound(self):
        body = "#!/bin/sh\necho '{\"findings\":[]}'\n"
        self.assertEqual(self._main(body, "--timeout-seconds", "86400"), 0)
        self.assertEqual(self._main(body, "--timeout-seconds", "86401"), 2)


class RunOnceTimeoutTest(unittest.TestCase):
    def test_hung_child_is_killed_not_awaited_forever(self):
        if not hasattr(os, "wait4"):
            self.skipTest("wait4 unavailable on this platform")
        start = time.monotonic()
        sample, _ = bench.run_once(["sleep", "30"], timeout_s=0.2)
        self.assertTrue(sample["timeout"])
        self.assertNotEqual(sample["exit_code"], 0)
        self.assertLess(time.monotonic() - start, 10)

    def test_reap_race_at_timeout_boundary_never_crashes(self):
        if not hasattr(os, "wait4"):
            self.skipTest("wait4 unavailable on this platform")
        for _ in range(50):
            sample, _ = bench.run_once(["/bin/true"], timeout_s=0.001)
            self.assertIn(sample["exit_code"], (0, -9))

    def test_timeout_kills_whole_process_group(self):
        if not hasattr(os, "wait4"):
            self.skipTest("wait4 unavailable on this platform")
        with tempfile.TemporaryDirectory() as tmp:
            pid_file = Path(tmp) / "grandchild.pid"
            script = Path(tmp) / "wrapper"
            script.write_text(f"#!/bin/sh\nsleep 30 & echo $! > {pid_file}\nwait\n")
            script.chmod(0o755)
            sample, _ = bench.run_once([str(script)], timeout_s=0.3)
            self.assertTrue(sample["timeout"])
            grandchild = int(pid_file.read_text().strip())
            for _ in range(40):
                try:
                    os.kill(grandchild, 0)
                except ProcessLookupError:
                    break
                time.sleep(0.05)
            else:
                self.fail(f"grandchild {grandchild} survived the timeout kill")

    def test_sigterm_end_to_end_cleans_up(self):
        if not hasattr(os, "wait4") or shutil.which("cc") is None:
            self.skipTest("needs wait4 and cc")
        with tempfile.TemporaryDirectory() as tmp:
            pid_file, scratch = Path(tmp) / "pid", Path(tmp) / "scratch"
            scratch.mkdir()
            fake = Path(tmp) / "fake"
            fake.write_text(f"#!/bin/sh\necho $$ > {pid_file}\nexec sleep 30\n")
            fake.chmod(0o755)
            proc = subprocess.Popen(
                [sys.executable, bench.__file__, "--binary", str(fake),
                 "--repo", tmp, "--runs", "1", "--exact-rss"],
                env={**os.environ, "TMPDIR": str(scratch)}, start_new_session=True,
            )
            deadline = time.monotonic() + 20
            while not (pid_file.exists() and pid_file.read_text().strip()):
                self.assertLess(time.monotonic(), deadline, "child never started")
                time.sleep(0.02)
            child = int(pid_file.read_text())
            os.killpg(proc.pid, signal.SIGTERM)
            self.assertEqual(proc.wait(timeout=20), 128 + signal.SIGTERM)
            deadline = time.monotonic() + 5
            while time.monotonic() < deadline:
                try:
                    os.kill(child, 0)
                except ProcessLookupError:
                    break
                time.sleep(0.02)
            else:
                os.kill(child, signal.SIGKILL)
                self.fail("measured child survived SIGTERM")
            self.assertEqual(list(scratch.glob("synvak-*")), [])

    def test_sigterm_handler_raises_system_exit(self):
        previous = bench.install_sigterm_handler()
        try:
            with self.assertRaises(SystemExit) as caught:
                os.kill(os.getpid(), signal.SIGTERM)
            self.assertEqual(caught.exception.code, 128 + signal.SIGTERM)
        finally:
            signal.signal(signal.SIGTERM, previous or signal.SIG_DFL)

    def test_fast_child_is_not_timed_out(self):
        if not hasattr(os, "wait4"):
            self.skipTest("wait4 unavailable on this platform")
        sample, _ = bench.run_once(["true"], timeout_s=10.0)
        self.assertFalse(sample["timeout"])
        self.assertEqual(sample["exit_code"], 0)

    @unittest.skipUnless(
        sys.platform.startswith("linux") and hasattr(os, "wait4"),
        "Linux wait4 only",
    )
    def test_child_rss_floor_marks_small_child_inexact(self):
        ballast = bytearray(200 << 20)
        sample, _ = bench.run_once(["/bin/true"], timeout_s=10.0)
        self.assertGreaterEqual(sample["rss_floor_kib"], 150 * 1024)
        self.assertFalse(sample["rss_exact"])
        self.assertIsNotNone(ballast)

    def test_binary_info_survives_a_hanging_version_call(self):
        with tempfile.TemporaryDirectory() as tmp:
            fake = Path(tmp) / "fake-synvak"
            fake.write_text("#!/bin/sh\nsleep 30\n")
            fake.chmod(0o755)
            start = time.monotonic()
            info = bench.binary_info(fake, version_timeout_s=0.2)
            self.assertEqual(info["version"], "")
            self.assertLess(time.monotonic() - start, 10)


class MainCliTest(unittest.TestCase):
    def test_unwritable_report_out_returns_2_before_measuring(self):
        with tempfile.TemporaryDirectory() as tmp:
            missing = str(Path(tmp) / "missing-dir" / "report.json")
            argv = ["bench.py", "--repo", tmp, "--report-out", missing]
            with mock.patch.object(bench, "wait4_supported", return_value=True), \
                    mock.patch.object(sys, "argv", argv):
                self.assertEqual(bench.main(), 2)


class EndToEndCliTest(unittest.TestCase):
    def _fake(self, directory: Path, name: str, log: Path | None = None) -> Path:
        binary = directory / name
        report = (
            '{"findings":[{"signal_id":"SVK1001","db_entry_id":"x"},'
            '{"signal_id":"SVK9002","db_entry_id":null}],'
            '"scope":{"files_scanned":3,"files_skipped":1}}'
        )
        lines = [
            "#!/bin/sh",
            'if [ "$1" = "--version" ]; then echo fake-1.0; exit 0; fi',
            f'echo "{name}" >> "{log}"' if log is not None else "",
            f"cat <<'EOF'\n{report}\nEOF",
        ]
        binary.write_text("\n".join(line for line in lines if line) + "\n",
                          encoding="utf-8")
        binary.chmod(0o755)
        return binary

    def _run(self, argv: list[str]) -> tuple[int, str, str]:
        out, err = io.StringIO(), io.StringIO()
        with mock.patch.object(sys, "argv", ["bench.py", *argv]), \
                contextlib.redirect_stdout(out), \
                contextlib.redirect_stderr(err):
            try:
                code = bench.main()
            except SystemExit as exc:
                code = int(exc.code)
        return code, out.getvalue(), err.getvalue()

    def test_ab_end_to_end_reports_labels_deltas_and_interleaved_order(self):
        if not bench.wait4_supported():
            self.skipTest("wait4 unavailable on this platform")
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            log = root / "order.log"
            candidate = self._fake(root, "candidate", log)
            baseline = self._fake(root, "baseline", log)
            report_path = root / "report.json"
            code, _stdout, stderr = self._run([
                "--binary", str(candidate), "--baseline-binary", str(baseline),
                "--repo", tmp, "--runs", "3", "--warmup", "0",
                "--report-out", str(report_path),
            ])
            self.assertEqual(code, 0, stderr)
            report = json.loads(report_path.read_text(encoding="utf-8"))
            self.assertEqual(sorted(report["results"]), ["baseline", "candidate"])
            self.assertIsNotNone(report["comparison"]["wall_ms_median_pct_delta"])
            self.assertIsNotNone(report["comparison"]["rss_kib_median_pct_delta"])
            order = log.read_text(encoding="utf-8").split()
            self.assertEqual(len(order), 6)
            self.assertEqual(sorted(order), ["baseline"] * 3 + ["candidate"] * 3)
            for index in range(0, 6, 2):
                self.assertEqual(sorted(order[index:index + 2]),
                                 ["baseline", "candidate"])

    def test_fail_on_budget_exit_codes(self):
        if not bench.wait4_supported():
            self.skipTest("wait4 unavailable on this platform")
        with tempfile.TemporaryDirectory() as tmp:
            binary = self._fake(Path(tmp), "fake")
            passing = self._run([
                "--binary", str(binary), "--repo", tmp, "--runs", "1",
                "--warmup", "0", "--max-wall-ms", "60000",
                "--max-rss-mib", "1024", "--fail-on-budget",
            ])
            self.assertEqual(passing[0], 0, passing[2])
            failing = self._run([
                "--binary", str(binary), "--repo", tmp, "--runs", "1",
                "--warmup", "0", "--max-wall-ms", "0", "--max-rss-mib", "0",
                "--fail-on-budget",
            ])
            self.assertEqual(failing[0], 1, failing[2])
            self.assertIn("BUDGET:", failing[1])

    def test_stdout_summary_surfaces_findings_and_files(self):
        if not bench.wait4_supported():
            self.skipTest("wait4 unavailable on this platform")
        with tempfile.TemporaryDirectory() as tmp:
            binary = self._fake(Path(tmp), "fake")
            code, stdout, stderr = self._run([
                "--binary", str(binary), "--repo", tmp, "--runs", "1",
                "--warmup", "0",
            ])
            self.assertEqual(code, 0, stderr)
            for field in (
                "findings_total=2",
                "incomplete_svk9=1",
                "files_scanned=3",
                "files_skipped=1",
                "deterministic_output=True",
            ):
                self.assertIn(field, stdout)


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

    def test_blob_bomb_has_oversized_package_json(self):
        tree = self._tree("blob-bomb")
        self.assertIn("\tpackage.json", tree)


if __name__ == "__main__":
    unittest.main()
