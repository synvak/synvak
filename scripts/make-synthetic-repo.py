#!/usr/bin/env python3
"""Create a deterministic synthetic git repository for timing synvak.

Usage:
  python3 scripts/make-synthetic-repo.py PATH [--files N] [--scenario NAME]

PATH must not exist. The repository gets two commits on `main`, and `base`
points at the first, so both `synvak audit --repo PATH` and
`synvak diff base HEAD --repo PATH` can be measured. The first commit has N files
(default 10000): ordinary source files plus a few inert catalog files. Files are
only written to the object store, never checked out.

Scenarios stress different code paths under the same file count:
  uniform        ordinary files plus the fixed CATALOG (default, historic)
  catalog-heavy  half the tree is catalog paths in per-service directories
  padding        `!pad*` Tier-2 padding files sorting before a `zzz/` catalog
  symlink        a directory symlink (`linkdir -> payload`) with catalog files
                 under the target, exercising virtual-path projection

Requires git 2.32 or newer. A failed run leaves PATH behind; remove it before
running again.
"""

from __future__ import annotations

import argparse
import contextlib
import os
import subprocess
import sys
from typing import IO

FIXTURE = "echo synvak-fixture"
IDENTITY = "synvak-synthetic <synthetic@synvak.invalid>"
FIRST_DATE = "1767225600 +0000"
SECOND_DATE = "1767312000 +0000"
EXTENSIONS = ("rs", "py", "js", "ts", "go", "md")

CATALOG = {
    ".envrc": f"{FIXTURE}\n",
    "Makefile": f"all:\n\t{FIXTURE}\n",
    "package.json": f'{{"name":"synthetic","scripts":{{"test":"{FIXTURE}"}}}}\n',
    ".vscode/tasks.json": (
        f'{{"version":"2.0.0","tasks":[{{"label":"x","type":"shell",'
        f'"command":"{FIXTURE}","runOptions":{{"runOn":"folderOpen"}}}}]}}\n'
    ),
    "services/api/.envrc": f"{FIXTURE}\n",
}
# Changed in the second commit, so the diff has something to report.
CHANGED_PACKAGE_JSON = (
    f'{{"name":"synthetic","scripts":{{"postinstall":"{FIXTURE}"}}}}\n'
)


def ordinary_path(index: int) -> str:
    extension = EXTENSIONS[index % len(EXTENSIONS)]
    return (
        f"src/mod{index // 2500:03}/pkg{index // 100 % 25:02}/"
        f"file{index:07}.{extension}"
    )


def source(index: int, revision: int) -> str:
    return f"// synthetic file {index}, revision {revision}\nvalue = {index}\n"


def write_data(out: IO[bytes], text: str) -> None:
    raw = text.encode()
    out.write(b"data %d\n" % len(raw))
    out.write(raw)
    out.write(b"\n")


Entry = tuple[str, str, str]  # (path, text, git mode)


def write_file(out: IO[bytes], entry: Entry) -> None:
    path, text, mode = entry
    out.write(f"M {mode} inline {path}\n".encode())
    write_data(out, text)


def ordinary_entries(count: int, start: int = 0) -> tuple[list[Entry], list[int]]:
    entries = [
        (ordinary_path(index), source(index, 0), "100644")
        for index in range(start, start + count)
    ]
    return entries, list(range(start, start + count))


def scenario_entries(files: int, scenario: str) -> tuple[list[Entry], list[int]]:
    """First-commit entries plus the ordinary indices the 2nd commit touches."""
    catalog: list[Entry] = [(p, t, "100644") for p, t in CATALOG.items()]
    if scenario == "uniform":
        ordinary, indices = ordinary_entries(files - len(catalog))
        return catalog + ordinary, indices
    if scenario == "catalog-heavy":
        templates = list(CATALOG.items())
        heavy: list[Entry] = []
        service = 0
        while len(heavy) < files // 2:
            for relpath, text in templates:
                if len(heavy) >= files // 2:
                    break
                heavy.append((f"svc{service:04}/{relpath}", text, "100644"))
            service += 1
        ordinary, indices = ordinary_entries(files - len(heavy))
        return heavy + ordinary, indices
    if scenario == "padding":
        moved = [(f"zzz/{p}", t, "100644") for p, t in CATALOG.items()]
        ordinary, indices = ordinary_entries(10)
        padding_count = files - len(moved) - len(ordinary)
        padding: list[Entry] = [
            (f"!pad{index:06}.txt", "padding\n", "100644")
            for index in range(padding_count)
        ]
        return padding + moved + ordinary, indices
    if scenario == "symlink":
        extra: list[Entry] = [
            ("payload/.vscode/tasks.json", CATALOG[".vscode/tasks.json"], "100644"),
            ("payload/run.sh", f"{FIXTURE}\n", "100755"),
            ("linkdir", "payload", "120000"),
        ]
        ordinary, indices = ordinary_entries(files - len(catalog) - len(extra))
        return catalog + extra + ordinary, indices
    raise ValueError(f"unknown scenario: {scenario}")


def write_commit(
    out: IO[bytes], date: str, message: str, mark: bytes = b""
) -> None:
    out.write(b"commit refs/heads/main\n" + mark)
    out.write(f"committer {IDENTITY} {date}\n".encode())
    write_data(out, message)


def write_stream(out: IO[bytes], files: int, scenario: str) -> None:
    entries, ordinary_indices = scenario_entries(files, scenario)
    write_commit(out, FIRST_DATE, "synthetic base", mark=b"mark :1\n")
    for entry in entries:
        write_file(out, entry)
    # synvak takes no `HEAD~1`, so the diff base needs a name of its own.
    out.write(b"reset refs/heads/base\nfrom :1\n\n")
    # A later commit in the same stream continues from the branch tip.
    write_commit(out, SECOND_DATE, "synthetic change")
    out.write(b"from refs/heads/base\n")
    write_file(out, ("package.json", CHANGED_PACKAGE_JSON, "100644"))
    for index in ordinary_indices[::100]:
        write_file(out, (ordinary_path(index), source(index, 1), "100644"))
    # With --done, git rejects a stream that stops before this line.
    out.write(b"done\n")


def git_environment() -> dict[str, str]:
    """The caller's environment without any git setting or user config."""
    env = {k: v for k, v in os.environ.items() if not k.startswith("GIT_")}
    env["GIT_CONFIG_NOSYSTEM"] = "1"
    env["GIT_CONFIG_GLOBAL"] = os.devnull
    return env


def create(path: str, files: int, scenario: str) -> None:
    env = git_environment()
    os.mkdir(path)  # Fails if anything already exists there.
    subprocess.run(
        ["git", "init", "--quiet", "--template=", "--object-format=sha1",
         "--initial-branch=main", "--", path],
        check=True,
        env=env,
    )
    command = ["git", "-C", path, "fast-import", "--quiet", "--done"]
    with subprocess.Popen(command, stdin=subprocess.PIPE, env=env) as process:
        assert process.stdin is not None
        try:
            write_stream(process.stdin, files, scenario)
        except BrokenPipeError:
            pass  # git quit early; the exit code checked below says why.
        finally:
            # Closing flushes, which must not hide an error from above.
            with contextlib.suppress(BrokenPipeError):
                process.stdin.close()
    if process.returncode != 0:
        raise subprocess.CalledProcessError(process.returncode, command)


def main() -> int:
    parser = argparse.ArgumentParser(description=(__doc__ or "").partition("\n")[0])
    parser.add_argument("path", help="directory to create (must not exist)")
    parser.add_argument("--files", type=int, default=10_000, help="default: 10000")
    parser.add_argument(
        "--scenario",
        choices=("uniform", "catalog-heavy", "padding", "symlink"),
        default="uniform",
        help="default: uniform",
    )
    args = parser.parse_args()
    minimum = len(CATALOG) + 3 if args.scenario == "symlink" else len(CATALOG) + 10
    if args.files < minimum:
        parser.error(f"--files must be at least {minimum} for scenario {args.scenario}")
    if os.path.lexists(args.path):
        parser.error(f"refusing to use an existing path: {args.path}")
    create(args.path, args.files, args.scenario)
    return 0


if __name__ == "__main__":
    sys.exit(main())
