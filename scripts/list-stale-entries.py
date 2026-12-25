#!/usr/bin/env python3
"""ADR-0018 §6: list database entries that must be checked against their tool again.

An entry is stale when its latest evidence `checked_at` is more than
`--max-age-days` days before the reference day. Every status is listed.
Reads local files only. Run it before each `0.x.0` release.

Exit codes: 0 no stale entry, 1 some stale, 2 usage error or malformed data.

Examples:
  python3 scripts/list-stale-entries.py
  python3 scripts/list-stale-entries.py --today 2027-06-01
  python3 scripts/list-stale-entries.py --max-age-days 90 --entries-dir PATH
"""

from __future__ import annotations

import argparse
import datetime
import re
import sys
import tomllib
from pathlib import Path

DEFAULT_ENTRIES = (
    Path(__file__).resolve().parent.parent / "crates/synvak-db/db/entries"
)
STATUSES = ("active", "historical", "deprecated")


def parse_date(text: object) -> datetime.date:
    """A strict `YYYY-MM-DD` date; raises ValueError for anything else."""
    # fromisoformat alone also takes forms such as `20261205`.
    if not isinstance(text, str) or not re.fullmatch(r"[0-9]{4}-[0-9]{2}-[0-9]{2}", text):
        raise ValueError(f"not a YYYY-MM-DD date string: {text!r}")
    return datetime.date.fromisoformat(text)


def is_word(value: object) -> bool:
    """A non-empty string that cannot break the one-line-per-entry output."""
    return isinstance(value, str) and value != "" and value.isprintable() and " " not in value


def read_entry(path: Path, today: datetime.date) -> tuple[str, str, datetime.date, list[str]]:
    """Returns (id, status, latest checked_at, evidence URLs); raises ValueError."""
    doc = tomllib.loads(path.read_text(encoding="utf-8"))
    entry_id, status, evidence = doc.get("id"), doc.get("status"), doc.get("evidence")
    if not is_word(entry_id):
        raise ValueError("missing or invalid `id`")
    if status not in STATUSES:
        raise ValueError(f"`status` must be one of {', '.join(STATUSES)}: {status!r}")
    if not isinstance(evidence, list) or not evidence:
        raise ValueError("missing `evidence`")
    dates, urls = [], []
    for item in evidence:
        if not isinstance(item, dict) or not is_word(item.get("url")):
            raise ValueError("evidence without a valid `url`")
        checked_at = parse_date(item.get("checked_at"))
        if checked_at > today:
            raise ValueError(f"`checked_at` {checked_at} is after the reference day {today}")
        dates.append(checked_at)
        urls.append(item["url"])
    return entry_id, status, max(dates), urls


def entry_files(directory: Path) -> list[Path]:
    """Every file under `directory`, refusing what `synvak-db/build.rs` refuses."""
    files = []
    for path in sorted(directory.iterdir()):
        if path.is_symlink():
            raise ValueError(f"symlink not allowed: {path}")
        if path.is_dir():
            files.extend(entry_files(path))
        elif path.name != ".gitkeep":
            if path.suffix != ".toml" or not path.is_file():
                raise ValueError(f"unexpected file: {path}")
            files.append(path)
    return files


def main() -> int:
    parser = argparse.ArgumentParser(description=(__doc__ or "").partition("\n")[0])
    parser.add_argument("--today", help="reference day, YYYY-MM-DD (default: today)")
    parser.add_argument("--max-age-days", type=int, default=180, help="default: 180")
    parser.add_argument("--entries-dir", type=Path, default=DEFAULT_ENTRIES)
    args = parser.parse_args()
    if args.max_age_days < 0:
        parser.error("--max-age-days must not be negative")
    try:
        today = (
            datetime.date.today()  # local, like the dates people write in the entries
            if args.today is None
            else parse_date(args.today)
        )
    except ValueError as error:
        parser.error(f"--today: {error}")

    try:
        files = entry_files(args.entries_dir)
    except (OSError, ValueError) as error:
        print(f"ERROR: {error}", file=sys.stderr)
        return 2
    if not files:
        print(f"ERROR: no entry files under {args.entries_dir}", file=sys.stderr)
        return 2

    stale, failed = [], False
    for path in files:
        try:
            entry_id, status, latest, urls = read_entry(path, today)
        except (OSError, ValueError, RecursionError) as error:  # TOML and UTF-8 errors are ValueError
            print(f"ERROR: {path}: {error}", file=sys.stderr)
            failed = True
            continue
        age = (today - latest).days
        if age > args.max_age_days:
            stale.append((latest, entry_id, status, age, urls))
    # A partial list would look complete, so bad data prints no list at all.
    if failed:
        return 2

    for latest, entry_id, status, age, urls in sorted(stale):
        print(f"{entry_id} [{status}] {latest} {age}d {' '.join(urls)}")
    print(
        f"{len(stale)} stale of {len(files)} entries "
        f"(older than {args.max_age_days} days on {today})"
    )
    return 1 if stale else 0


if __name__ == "__main__":
    sys.exit(main())
