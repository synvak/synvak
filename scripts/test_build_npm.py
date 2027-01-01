"""Tests for build-npm.py and the npm launcher, with fake binaries."""

import hashlib
import io
import json
import os
import shutil
import subprocess
import sys
import tarfile
import tempfile
import unittest
import zipfile
from pathlib import Path

SCRIPT = Path(__file__).resolve().parent / "build-npm.py"
VERSION = "1.2.3"
UNIX = [
    "x86_64-unknown-linux-musl",
    "aarch64-unknown-linux-musl",
    "x86_64-apple-darwin",
    "aarch64-apple-darwin",
]
FAKE = b'#!/bin/sh\necho "args:$*"\n[ "$1" = term ] && kill -TERM $$\nexit 1\n'
NODE = shutil.which("node")


class BuildNpmTest(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.dist = Path(temp.name) / "dist"
        self.out = Path(temp.name) / "out"
        self.dist.mkdir()
        for target in UNIX:
            with tarfile.open(self.dist / f"synvak-v{VERSION}-{target}.tar.gz", "w:gz") as tar:
                info = tarfile.TarInfo("synvak")
                info.size = len(FAKE)
                tar.addfile(info, io.BytesIO(FAKE))
        windows = self.dist / f"synvak-v{VERSION}-x86_64-pc-windows-msvc.zip"
        with zipfile.ZipFile(windows, "w") as zipped:
            zipped.writestr("synvak.exe", b"MZ")
        lines = [
            f"{hashlib.sha256(file.read_bytes()).hexdigest()}  {file.name}\n"
            for file in sorted(self.dist.iterdir())
        ]
        (self.dist / "SHA256SUMS").write_text("".join(lines))

    def build(self):
        command = [sys.executable, SCRIPT, "--dist", self.dist, "--out", self.out]
        return subprocess.run([*command, "--version", VERSION], capture_output=True, text=True)

    def launch(self, *args):
        """Run the launcher with every platform package next to it."""
        modules = self.out / "node_modules"
        for package in self.out.glob("*-*"):
            shutil.copytree(package, modules / "@synvak" / package.name)
        command = [NODE, self.out / "synvak" / "bin" / "synvak.js", *args]
        return subprocess.run(command, capture_output=True, text=True)

    def test_packages_pin_the_binaries_and_run_nothing_on_install(self):
        self.assertEqual(self.build().returncode, 0)
        main = json.loads((self.out / "synvak" / "package.json").read_text())
        names = set()
        for package in self.out.glob("*-*"):
            manifest = json.loads((package / "package.json").read_text())
            self.assertEqual(manifest["version"], VERSION)
            self.assertNotIn("scripts", manifest)
            self.assertEqual([f"{manifest['os'][0]}-{manifest['cpu'][0]}"], [package.name])
            (binary,) = (package / "bin").iterdir()
            self.assertTrue(os.access(binary, os.X_OK))
            names.add(manifest["name"])
        self.assertEqual(main["optionalDependencies"], dict.fromkeys(names, VERSION))
        self.assertEqual(len(names), 5)
        self.assertNotIn("scripts", main)
        self.assertNotIn("dependencies", main)

    def test_rejects_an_archive_that_does_not_match_its_checksum(self):
        archive = self.dist / f"synvak-v{VERSION}-{UNIX[0]}.tar.gz"
        archive.write_bytes(archive.read_bytes() + b"x")
        result = self.build()
        self.assertEqual(result.returncode, 1)
        self.assertEqual(result.stderr, f"ERROR: {archive.name} does not match SHA256SUMS\n")
        self.assertFalse((self.out / "synvak").exists())

    @unittest.skipUnless(NODE and os.name == "posix", "needs node and a POSIX shell")
    def test_launcher_forwards_arguments_output_and_exit_code(self):
        self.build()
        result = self.launch("audit", "a b")
        self.assertEqual((result.returncode, result.stdout), (1, "args:audit a b\n"))

    @unittest.skipUnless(NODE and os.name == "posix", "needs node and a POSIX shell")
    def test_launcher_dies_from_the_same_signal(self):
        self.build()
        self.assertEqual(self.launch("term").returncode, -15)

    @unittest.skipUnless(NODE and os.name == "posix", "needs node and a POSIX shell")
    def test_launcher_never_runs_a_binary_from_a_relative_node_path(self):
        self.build()
        repo = self.out / "repo"
        for package in self.out.glob("*-*"):
            shutil.copytree(package, repo / "node_modules" / "@synvak" / package.name)
        command = [NODE, self.out / "synvak" / "bin" / "synvak.js"]
        env = {**os.environ, "NODE_PATH": "node_modules"}
        result = subprocess.run(command, cwd=repo, env=env, capture_output=True, text=True)
        self.assertEqual((result.returncode, result.stdout), (3, ""))
        self.assertIn("NODE_PATH", result.stderr)

    @unittest.skipUnless(NODE and os.name == "posix", "needs node and a POSIX shell")
    def test_launcher_forwards_a_signal_to_the_binary(self):
        self.build()
        for package in self.out.glob("*-*"):
            shutil.copytree(package, self.out / "node_modules" / "@synvak" / package.name)
        for binary in self.out.glob("node_modules/@synvak/*/bin/synvak"):
            binary.write_text("#!/bin/sh\necho $$\nexec sleep 30\n")
        command = [NODE, self.out / "synvak" / "bin" / "synvak.js"]
        with subprocess.Popen(command, stdout=subprocess.PIPE, text=True) as launcher:
            child = int(launcher.stdout.readline())
            launcher.terminate()
            self.assertEqual(launcher.wait(10), -15)
            with self.assertRaises(ProcessLookupError):
                os.kill(child, 9)

    @unittest.skipUnless(NODE, "needs node")
    def test_launcher_without_a_binary_is_an_environment_error(self):
        self.build()
        command = [NODE, self.out / "synvak" / "bin" / "synvak.js"]
        result = subprocess.run(command, capture_output=True, text=True)
        self.assertEqual((result.returncode, result.stdout), (3, ""))
        self.assertIn("is not installed", result.stderr)


if __name__ == "__main__":
    unittest.main()
