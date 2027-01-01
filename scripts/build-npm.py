#!/usr/bin/env python3
"""Build the npm packages from the archives of a GitHub Release.

The packages repack the released binaries, so nothing is compiled here. Each
archive is checked against the SHA256SUMS of the release before it is read.
"""

import argparse
import hashlib
import json
import re
import shutil
import sys
import tarfile
import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
# npm platform and architecture -> Rust target and archive type.
TARGETS = {
    ("linux", "x64"): ("x86_64-unknown-linux-musl", "tar.gz"),
    ("linux", "arm64"): ("aarch64-unknown-linux-musl", "tar.gz"),
    ("darwin", "x64"): ("x86_64-apple-darwin", "tar.gz"),
    ("darwin", "arm64"): ("aarch64-apple-darwin", "tar.gz"),
    ("win32", "x64"): ("x86_64-pc-windows-msvc", "zip"),
}


def read_binary(dist: Path, archive: str, member: str) -> bytes:
    """Return one file of a release archive after checking its checksum."""
    data = (dist / archive).read_bytes()
    sums = dict(
        reversed(line.split(maxsplit=1))
        for line in (dist / "SHA256SUMS").read_text().splitlines()
    )
    if sums.get(archive) != hashlib.sha256(data).hexdigest():
        raise ValueError(f"{archive} does not match SHA256SUMS")
    if archive.endswith(".zip"):
        with zipfile.ZipFile(dist / archive) as zipped:
            return zipped.read(member)
    with tarfile.open(dist / archive) as tar:
        found = tar.extractfile(member)
        if found is None:
            raise ValueError(f"{archive}: {member} is not a regular file")
        return found.read()


def write_package(path: Path, manifest: dict) -> None:
    """Write package.json with the shared fields, and the license files."""
    shared = {
        "license": "MIT OR Apache-2.0",
        "homepage": "https://github.com/synvak/synvak#readme",
        "repository": {
            "type": "git",
            "url": "git+https://github.com/synvak/synvak.git",
            "directory": "npm",
        },
        "files": ["bin", "LICENSE-*"],
        "publishConfig": {"access": "public"},
    }
    path.mkdir(parents=True, exist_ok=True)
    text = json.dumps({**manifest, **shared}, indent=2) + "\n"
    (path / "package.json").write_text(text)
    for name in ("LICENSE-MIT", "LICENSE-APACHE"):
        shutil.copy(ROOT / name, path / name)


def build(dist: Path, out: Path, version: str) -> None:
    """Write one package per platform, and `synvak`, which depends on them."""
    for (system, cpu), (target, kind) in TARGETS.items():
        binary = "synvak.exe" if system == "win32" else "synvak"
        content = read_binary(dist, f"synvak-v{version}-{target}.{kind}", binary)
        path = out / f"{system}-{cpu}"
        write_package(
            path,
            {
                "name": f"@synvak/{system}-{cpu}",
                "version": version,
                "description": f"The synvak binary for {system} {cpu}. Install `synvak` instead.",
                "os": [system],
                "cpu": [cpu],
                # Yarn keeps packages zipped, and a binary cannot run from a zip.
                "preferUnplugged": True,
            },
        )
        (path / "bin").mkdir()
        (path / "bin" / binary).write_bytes(content)
        (path / "bin" / binary).chmod(0o755)
    write_package(
        out / "synvak",
        {
            "name": "synvak",
            "version": version,
            "description": "See what a repository will run on your machine before you open it.",
            "keywords": ["security", "supply-chain", "git", "autorun", "static-analysis"],
            "bin": {"synvak": "bin/synvak.js"},
            "engines": {"node": ">=18"},
            "optionalDependencies": {
                f"@synvak/{system}-{cpu}": version for system, cpu in TARGETS
            },
        },
    )
    shutil.copytree(ROOT / "npm" / "bin", out / "synvak" / "bin")
    shutil.copy(ROOT / "npm" / "README.md", out / "synvak" / "README.md")


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--dist", type=Path, required=True, help="downloaded release files")
    parser.add_argument("--out", type=Path, required=True, help="directory to create")
    parser.add_argument("--version", required=True, help="release version, as X.Y.Z")
    args = parser.parse_args()
    if not re.fullmatch(r"\d+\.\d+\.\d+", args.version):
        parser.error("--version must be X.Y.Z")
    if args.out.exists():
        parser.error(f"{args.out} already exists")
    try:
        build(args.dist, args.out, args.version)
    except (OSError, ValueError, KeyError) as err:
        print(f"ERROR: {err}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
