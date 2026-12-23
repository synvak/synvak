#!/usr/bin/env python3
"""Create a deterministic synthetic git repository for timing synvak.

Usage:
  python3 scripts/make-synthetic-repo.py PATH [--files N]

PATH must not exist. The repository gets two commits on `main`, and `base`
points at the first, so both `synvak audit --repo PATH` and
`synvak diff base HEAD --repo PATH` can be measured. The first commit has N files
(default 10000): ordinary source files plus a few inert catalog files. Files are
only written to the object store, never checked out.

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


def write_file(out: IO[bytes], path: str, text: str) -> None:
    out.write(f"M 100644 inline {path}\n".encode())
    write_data(out, text)


def write_commit(
    out: IO[bytes], date: str, message: str, mark: bytes = b""
) -> None:
    out.write(b"commit refs/heads/main\n" + mark)
    out.write(f"committer {IDENTITY} {date}\n".encode())
    write_data(out, message)


def write_stream(out: IO[bytes], files: int) -> None:
    ordinary = files - len(CATALOG)
    write_commit(out, FIRST_DATE, "synthetic base", mark=b"mark :1\n")
    for path, text in CATALOG.items():
        write_file(out, path, text)
    for index in range(ordinary):
        write_file(out, ordinary_path(index), source(index, 0))
    # synvak takes no `HEAD~1`, so the diff base needs a name of its own.
    out.write(b"reset refs/heads/base\nfrom :1\n\n")
    # A later commit in the same stream continues from the branch tip.
    write_commit(out, SECOND_DATE, "synthetic change")
    out.write(b"from refs/heads/base\n")
    write_file(out, "package.json", CHANGED_PACKAGE_JSON)
    for index in range(0, ordinary, 100):
        write_file(out, ordinary_path(index), source(index, 1))
    # With --done, git rejects a stream that stops before this line.
    out.write(b"done\n")


def git_environment() -> dict[str, str]:
    """The caller's environment without any git setting or user config."""
    env = {k: v for k, v in os.environ.items() if not k.startswith("GIT_")}
    env["GIT_CONFIG_NOSYSTEM"] = "1"
    env["GIT_CONFIG_GLOBAL"] = os.devnull
    return env


def create(path: str, files: int) -> None:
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
            write_stream(process.stdin, files)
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
    args = parser.parse_args()
    if args.files < len(CATALOG):
        parser.error(f"--files must be at least {len(CATALOG)}")
    if os.path.lexists(args.path):
        parser.error(f"refusing to use an existing path: {args.path}")
    create(args.path, args.files)
    return 0


if __name__ == "__main__":
    sys.exit(main())
