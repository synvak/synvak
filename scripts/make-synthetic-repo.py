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
  catalog-heavy  half the tree is per-service `.envrc` files (root and
                 `services/api/`) that match the direnv rule at any depth
  padding        `!pad*` Tier-2 padding files sorting before a late `zzz/`
                 `.envrc` catalog
  symlink        a directory symlink (`linkdir -> payload`) with catalog files
                 under the target, exercising virtual-path projection; the root
                 `.vscode/tasks.json` entry is omitted
  blob-bomb      one ~2 MiB `package.json` exceeding the 1 MiB exec-config
                 limit (expected fail-closed SVK9002), plus ordinary files

Requires git 2.32 or newer. A failed run leaves PATH behind; remove it before
running again.
"""

from __future__ import annotations

import argparse
import contextlib
import os
import subprocess
import sys
from itertools import chain
from typing import IO, Iterator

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
CATALOG_ENTRIES: tuple[Entry, ...] = tuple(
    (path, text, "100644") for path, text in CATALOG.items()
)
BLOB_BOMB_ENTRY: Entry = (
    "package.json",
    '{"scripts":{"test":"echo ' + "a" * 2_000_000 + '"}}\n',
    "100644",
)
MINIMUM_FILES = {
    "uniform": len(CATALOG),
    "catalog-heavy": 15,
    "padding": 12,
    "symlink": 8,
    "blob-bomb": 21,
}


def write_file(out: IO[bytes], entry: Entry) -> None:
    path, text, mode = entry
    out.write(f"M {mode} inline {path}\n".encode())
    write_data(out, text)


def ordinary_entries(indices: range) -> Iterator[Entry]:
    for index in indices:
        yield (ordinary_path(index), source(index, 0), "100644")


def catalog_heavy_entries(files: int) -> Iterator[Entry]:
    count = files // 2
    templates = (".envrc", "services/api/.envrc")
    service = 0
    emitted = 0
    while emitted < count:
        for relpath in templates:
            if emitted >= count:
                return
            yield (f"svc{service:04}/{relpath}", CATALOG[relpath], "100644")
            emitted += 1
        service += 1


def padding_entries(files: int) -> Iterator[Entry]:
    moved = [
        (f"zzz/{path}", CATALOG[path], "100644")
        for path in (".envrc", "services/api/.envrc")
    ]
    padding_count = files - len(moved) - 10
    for index in range(padding_count):
        yield (f"!pad{index:06}.txt", "padding\n", "100644")
    yield from moved


def symlink_entries(files: int) -> Iterator[Entry]:
    catalog = tuple(
        entry for entry in CATALOG_ENTRIES if entry[0] != ".vscode/tasks.json"
    )
    extra: list[Entry] = [
        ("payload/.vscode/tasks.json", CATALOG[".vscode/tasks.json"], "100644"),
        ("payload/run.sh", f"{FIXTURE}\n", "100755"),
        # A matching-at-any-depth catalog file under the target makes the
        # linkdir projection observable as findings at both real paths.
        ("payload/.envrc", CATALOG[".envrc"], "100644"),
        ("linkdir", "payload", "120000"),
    ]
    yield from catalog
    yield from extra
    ordinary_count = files - len(catalog) - len(extra)
    yield from ordinary_entries(range(ordinary_count))


def scenario_entries(files: int, scenario: str) -> tuple[Iterator[Entry], range]:
    """Stream first-commit entries plus the ordinary indices commit two touches."""
    if scenario == "uniform":
        indices = range(files - len(CATALOG_ENTRIES))
        return chain(CATALOG_ENTRIES, ordinary_entries(indices)), indices
    if scenario == "catalog-heavy":
        indices = range(files - files // 2)
        return chain(catalog_heavy_entries(files), ordinary_entries(indices)), indices
    if scenario == "padding":
        indices = range(10)
        return chain(padding_entries(files), ordinary_entries(indices)), indices
    if scenario == "symlink":
        indices = range(files - 7)
        return chain(symlink_entries(files), ordinary_entries(indices)), indices
    if scenario == "blob-bomb":
        indices = range(files - 1)
        entries = chain((BLOB_BOMB_ENTRY,), ordinary_entries(indices))
        return entries, indices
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
    if scenario == "blob-bomb":
        write_file(out, BLOB_BOMB_ENTRY)
    else:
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
        choices=tuple(MINIMUM_FILES),
        default="uniform",
        help="scenario to generate (default: uniform)",
    )
    args = parser.parse_args()
    minimum = MINIMUM_FILES[args.scenario]
    if args.files < minimum:
        parser.error(f"--files must be at least {minimum} for scenario {args.scenario}")
    if os.path.lexists(args.path):
        parser.error(f"refusing to use an existing path: {args.path}")
    create(args.path, args.files, args.scenario)
    return 0


if __name__ == "__main__":
    sys.exit(main())
