"""Shared pytest fixtures for SluiceGate.

Two adapter fixtures are the only places that know your real signatures:

- `parse(line, line_number=1, file_path=FILE_PATH, created=CREATED)` -> flat dict keyed
  by ECS dotted names ("source.ip", "event.outcome", ...). One line, no year state.
- `resolve(stamps, year)` -> `Resolved`: feeds BSD syslog stamps ("Dec 10 06:55:46")
  through the year-rollover logic in order and reports the result and the final state.

Why adapters: the parser, the Pydantic model and where the rollover state lives are
yours to design (zone 1). When a signature changes, you edit one fixture, not 30 tests.
"""

import sqlite3
from collections.abc import Callable, Iterator
from pathlib import Path
from typing import Any, NamedTuple

import pytest

import sluicegate
from sluicegate.db import connect_db, init_db
from sluicegate.detect import run_rule
from sluicegate.ingest import IngestStats, ingest_file
from sluicegate.parser import parse_line
from sluicegate.rules import load_rules
from sluicegate.timestamps import YearResolver

# Defaults that match the case list: --year 2026, --tz UTC.
YEAR = 2026
TZ = "UTC"
FILE_PATH = "/sample/OpenSSH_2k.log"
CREATED = "2026-12-18T00:00:00Z"  # event.created: one pipeline clock value per run
ParseFn = Callable[..., dict[str, Any]]


class Resolved(NamedTuple):
    """Result of running a sequence of syslog stamps through the rollover logic."""

    timestamps: list[str]  # one ISO-8601 UTC @timestamp per input stamp, in order
    active_year: int  # state after the last stamp
    high_water_ts: str  # ISO-8601 UTC, state after the last stamp
    out_of_order_lines: int  # counter after the last stamp


ResolveFn = Callable[[list[str], int], Resolved]


@pytest.fixture
def parse() -> ParseFn:
    def _parse(
        line: str,
        line_number: int = 1,
        file_path: str = FILE_PATH,
        created: str = CREATED,
        tz: str = TZ,
    ) -> dict[str, Any]:
        event = parse_line(
            line=line,
            line_number=line_number,
            file_path=file_path,
            created=created,
            # fresh resolver per call: single-line tests must not share year state
            resolver=YearResolver(year=YEAR, tz=tz),
        )
        return event.model_dump(by_alias=True)

    return _parse


ResolveFn = Callable[..., Resolved]


@pytest.fixture
def resolve() -> ResolveFn:
    """Run BSD syslog stamps through the year-rollover logic, in order."""

    def _resolve(stamps: list[str], year: int, tz: str = TZ) -> Resolved:
        r = YearResolver(year=year, tz=tz)
        out = [r.resolve(s) for s in stamps]
        return Resolved(
            out,
            r.active_year,
            r.high_water_ts.strftime("%Y-%m-%dT%H:%M:%SZ"),
            r.out_of_order_lines,
        )

    return _resolve


ParseLinesFn = Callable[[list[str], int], list[dict[str, Any]]]


@pytest.fixture
def parse_lines() -> ParseLinesFn:
    """Parse several lines IN ORDER through the real parse path, sharing year state.

    This is what the ingest loop will do. Line numbers start at 1.

    One YearResolver is shared across the lines of ONE call, never across tests.
    """

    def _parse_lines(lines: list[str], year: int) -> list[dict[str, Any]]:
        resolver = YearResolver(year=year, tz=TZ)
        return [
            parse_line(
                line=line,
                line_number=n,
                file_path=FILE_PATH,
                created=CREATED,
                resolver=resolver,
            ).model_dump(by_alias=True)
            for n, line in enumerate(lines, start=1)
        ]

    return _parse_lines


@pytest.fixture
def db(tmp_path: Path) -> Iterator[sqlite3.Connection]:
    """A fresh database with both tables, closed after the test."""
    conn = connect_db(tmp_path / "sluicegate.db")
    try:
        init_db(conn)
        yield conn
    finally:
        conn.close()


IngestFn = Callable[..., IngestStats]


@pytest.fixture
def ingest(db: sqlite3.Connection) -> IngestFn:
    """Ingest a file into `db` as one run would: a fresh YearResolver per call."""

    def _ingest(
        path: Path, batch_size: int = 1000, created: str = CREATED
    ) -> IngestStats:
        return ingest_file(
            path,
            db,
            YearResolver(year=YEAR, tz=TZ),
            batch_size=batch_size,
            event_created=created,
        )

    return _ingest


DETECTIONS_DIR = Path(sluicegate.__file__).parent / "detections"

DetectFn = Callable[[str, list[str]], list[dict[str, Any]]]


@pytest.fixture
def detect(db: sqlite3.Connection, ingest: IngestFn, tmp_path: Path) -> DetectFn:
    """Ingest log lines, run one rule's SQL and return its rows as dicts.

    Goes through the real parser, so a test input is a log line, not a hand-made row.
    A missing or misnamed rule file fails: a silent skip once hid a wrong file name.
    """

    def _detect(rule_id: str, lines: list[str]) -> list[dict[str, Any]]:
        sql_path = DETECTIONS_DIR / f"{rule_id}.sql"
        if not sql_path.exists():
            found = sorted(p.name for p in DETECTIONS_DIR.glob("*.sql"))
            pytest.fail(f"{sql_path.name} not found in detections/, which has {found}")
        log = tmp_path / "auth.log"
        log.write_text("".join(f"{line}\n" for line in lines), encoding="utf-8")
        ingest(log)
        cursor = db.execute(sql_path.read_text(encoding="utf-8"))
        names = [column[0] for column in cursor.description]
        return [dict(zip(names, row, strict=True)) for row in cursor]

    return _detect


AlertsFn = Callable[[str, list[str]], list[dict[str, Any]]]


@pytest.fixture
def alerts(db: sqlite3.Connection, ingest: IngestFn, tmp_path: Path) -> AlertsFn:
    """Ingest log lines, run one packaged rule and return its alerts as plain dicts."""

    def _alerts(rule_id: str, lines: list[str]) -> list[dict[str, Any]]:
        [rule] = [r for r in load_rules() if r.id == rule_id]
        log = tmp_path / "auth.log"
        log.write_text("".join(f"{line}\n" for line in lines), encoding="utf-8")
        ingest(log)
        return [a.model_dump(by_alias=True) for a in run_rule(db, rule, CREATED)]

    return _alerts
