#!/usr/bin/env python3
"""Generation-only tests for scripts/make-synthetic-repo.py."""

from __future__ import annotations

import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

SCRIPT = Path(__file__).with_name("make-synthetic-repo.py")


class SyntheticRepoTests(unittest.TestCase):
    def generate(self, files: int, scenario: str):
        scratch = tempfile.TemporaryDirectory()
        self.addCleanup(scratch.cleanup)
        repo = os.path.join(scratch.name, "repo")
        result = subprocess.run(
            [
                sys.executable,
                str(SCRIPT),
                repo,
                "--files",
                str(files),
                "--scenario",
                scenario,
            ],
            capture_output=True,
            text=True,
            check=False,
        )
        return result, repo

    def build(self, files: int, scenario: str) -> str:
        result, repo = self.generate(files, scenario)
        self.assertEqual(result.returncode, 0, result.stderr)
        return repo

    def tree(self, repo: str) -> dict[str, tuple[str, str]]:
        output = subprocess.run(
            ["git", "-C", repo, "ls-tree", "-r", "HEAD"],
            capture_output=True,
            text=True,
            check=True,
        ).stdout
        entries: dict[str, tuple[str, str]] = {}
        for line in output.splitlines():
            meta, path = line.split("\t", 1)
            mode, kind, _object_id = meta.split()
            entries[path] = (mode, kind)
        return entries

    def test_uniform_minimum_builds(self) -> None:
        repo = self.build(5, "uniform")
        entries = self.tree(repo)
        self.assertIn(".envrc", entries)
        self.assertIn("package.json", entries)

    def test_uniform_below_minimum_rejected(self) -> None:
        result, _repo = self.generate(4, "uniform")
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("--files must be at least 5", result.stderr)

    def test_blob_bomb_builds_with_oversized_package_json(self) -> None:
        repo = self.build(300, "blob-bomb")
        entries = self.tree(repo)
        self.assertIn("package.json", entries)
        self.assertNotIn("src/huge.txt", entries)
        size = subprocess.run(
            ["git", "-C", repo, "cat-file", "-s", "HEAD:package.json"],
            capture_output=True,
            text=True,
            check=True,
        ).stdout
        self.assertGreater(int(size), 1024 * 1024)

    def test_catalog_heavy_has_per_service_envrc(self) -> None:
        repo = self.build(300, "catalog-heavy")
        entries = self.tree(repo)
        self.assertIn("svc0000/.envrc", entries)
        self.assertIn("svc0000/services/api/.envrc", entries)
        self.assertEqual(
            sum(path.endswith(".envrc") for path in entries),
            150,
        )

    def test_padding_has_pad_file_and_zzz_envrc(self) -> None:
        repo = self.build(300, "padding")
        entries = self.tree(repo)
        self.assertIn("!pad000000.txt", entries)
        self.assertIn("zzz/.envrc", entries)
        self.assertIn("zzz/services/api/.envrc", entries)

    def test_symlink_projects_only_payload_tasks(self) -> None:
        repo = self.build(300, "symlink")
        entries = self.tree(repo)
        self.assertEqual(entries["linkdir"], ("120000", "blob"))
        self.assertNotIn(".vscode/tasks.json", entries)
        self.assertIn("payload/.vscode/tasks.json", entries)
        self.assertIn("payload/.envrc", entries)

    def test_base_commit_has_exactly_the_requested_files(self) -> None:
        for scenario in ("uniform", "catalog-heavy", "padding", "symlink", "blob-bomb"):
            with self.subTest(scenario=scenario):
                repo = self.build(300, scenario)
                out = subprocess.run(
                    ["git", "-C", repo, "ls-tree", "-r", "--name-only", "base"],
                    capture_output=True, text=True, check=True).stdout
                self.assertEqual(len(out.splitlines()), 300)


if __name__ == "__main__":
    unittest.main()
