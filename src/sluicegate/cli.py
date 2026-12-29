"""Command line entry point: parse arguments, run the ingest, report, pick an exit code."""

import argparse
import logging
import sqlite3
import sys
from collections.abc import Sequence
from contextlib import closing
from pathlib import Path
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError

from sluicegate.db import connect_db, init_db
from sluicegate.errors import (
    EXIT_BAD_INPUT,
    EXIT_INTERRUPTED,
    EXIT_OK,
    EXIT_RUNTIME_ERROR,
    exit_code_for_error,
)
from sluicegate.ingest import IngestStats, ingest_file
from sluicegate.lock import LockHeldError, acquire_lock
from sluicegate.timestamps import YearResolver

DEFAULT_DB = Path("~/sluicegate/sluicegate.db")
MAX_PARSE_FAILURE_RATIO = 0.5

logger = logging.getLogger("sluicegate")


def _year(text: str) -> int:
    # BSD syslog has no year, so a typo here silently misdates every event.
    year = int(text)
    if not 1970 <= year <= 2100:
        raise argparse.ArgumentTypeError(f"{year} is not between 1970 and 2100")
    return year


def _timezone(text: str) -> str:
    # ZoneInfo raises ValueError, not ZoneInfoNotFoundError, for keys like "../etc".
    try:
        ZoneInfo(text)
    except (ZoneInfoNotFoundError, ValueError, OSError) as exc:
        raise argparse.ArgumentTypeError(f"unknown timezone {text!r}") from exc
    return text


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="sluicegate")
    commands = parser.add_subparsers(dest="command", required=True)
    run = commands.add_parser("run", help="ingest one sshd log file into SQLite")
    run.add_argument("--input", type=Path, required=True, help="sshd syslog file")
    run.add_argument("--year", type=_year, required=True, help="year of the first line")
    run.add_argument("--tz", type=_timezone, default="UTC", help="source host timezone")
    run.add_argument("--db", type=Path, default=DEFAULT_DB, help="SQLite database")
    run.add_argument(
        "--alerts",
        type=Path,
        default=Path("alerts.jsonl"),
        help="alert output file (not used until Week 3)",
    )
    return parser


def format_summary(stats: IngestStats) -> str:
    return (
        f"Processed {stats.lines_read} lines ({stats.parse_failure} _parse_failure, "
        f"{stats.unparsed} _unparsed, {stats.empty} empty) -> "
        f"inserted {stats.inserted}, already present {stats.already_present}"
    )


def is_wrong_source(stats: IngestStats) -> bool:
    non_empty = stats.lines_read - stats.empty
    return non_empty > 0 and stats.parse_failure / non_empty > MAX_PARSE_FAILURE_RATIO


def _run(args: argparse.Namespace) -> int:
    db_path = args.db.expanduser()
    resolver = YearResolver(year=args.year, tz=args.tz)
    # Lock first: a refused run must not touch the database.
    with acquire_lock(db_path), closing(connect_db(db_path)) as conn:
        init_db(conn)
        stats = ingest_file(args.input, conn, resolver)

    print(format_summary(stats))
    if stats.rotation_status == "new_after_rotation":
        logger.warning(
            "%s was ingested before with a different first line; treating it as a new "
            "file after log rotation",
            args.input,
        )
    if resolver.out_of_order_lines:
        logger.warning("%d lines were out of order", resolver.out_of_order_lines)
    if stats.lines_read == stats.empty:
        logger.warning("%s has no log lines", args.input)
    if is_wrong_source(stats):
        logger.warning(
            "%d of %d non-empty lines failed to parse; is %s an sshd log?",
            stats.parse_failure,
            stats.lines_read - stats.empty,
            args.input,
        )
        return EXIT_RUNTIME_ERROR
    return EXIT_OK


def main(argv: Sequence[str] | None = None) -> int:
    logging.basicConfig(
        stream=sys.stderr, level=logging.INFO, format="%(levelname)s: %(message)s"
    )
    args = build_parser().parse_args(argv)
    try:
        return _run(args)
    # KeyboardInterrupt is not an Exception, so it has to be named.
    except (KeyboardInterrupt, Exception) as exc:
        code = exit_code_for_error(exc)
        if code == EXIT_INTERRUPTED:
            logger.error("interrupted; finished batches are saved, re-run to continue")
        elif code == EXIT_BAD_INPUT or isinstance(
            exc, (LockHeldError, OSError, sqlite3.Error)
        ):
            logger.error("%s", exc)
        else:
            # Not a failure Design.md expects, so it is a bug: keep the traceback.
            logger.exception("unexpected error")
        return code
