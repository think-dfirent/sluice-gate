"""Ingest cases I1-I10 and I14-I16 from Cường's Week 2 list.

I11 (run lock), I12 (bad paths) and I13 (wrong source file) are about exit codes,
so they come with the CLI.
"""

import json
import sqlite3
from pathlib import Path
from typing import Any

import pytest
from conftest import CREATED, IngestFn, ParseFn

from sluicegate.ingest import RotatedFileError

SAMPLE = Path(__file__).parents[1] / "sample" / "OpenSSH_2k.log"

ACCEPTED = (
    "Dec 10 09:32:20 LabSZ sshd[24680]: Accepted password for fztu "
    "from 119.137.62.142 port 49116 ssh2"
)
FAILED = (
    "Dec 10 06:55:48 LabSZ sshd[24200]: Failed password for invalid user webmaster "
    "from 173.234.31.186 port 38926 ssh2"
)
FAILED_ROOT = (
    "Dec 10 07:07:38 LabSZ sshd[24206]: Failed password for root "
    "from 112.95.230.3 port 45378 ssh2"
)
UNPARSED = "Dec 10 09:33:00 LabSZ sshd[24680]: Connection closed by 119.137.62.142"
BROKEN = "this is not a syslog line"
FIVE_LINES = [FAILED, FAILED_ROOT, ACCEPTED, UNPARSED, BROKEN]


def write(path: Path, lines: list[str]) -> Path:
    path.write_bytes("".join(f"{line}\n" for line in lines).encode())
    return path


def count(db: sqlite3.Connection, table: str = "events") -> int:
    return db.execute(f"SELECT count(*) FROM {table}").fetchone()[0]


def stored(db: sqlite3.Connection) -> list[tuple[int, str]]:
    return db.execute(
        'SELECT "sluicegate.log.line_number", "event.original" FROM events ORDER BY 1'
    ).fetchall()


def test_i1_fresh_db_stores_every_line(
    db: sqlite3.Connection, ingest: IngestFn, tmp_path: Path
) -> None:
    stats = ingest(write(tmp_path / "auth.log", FIVE_LINES))
    assert stored(db) == list(enumerate(FIVE_LINES, start=1))
    assert (stats.inserted, stats.already_present) == (5, 0)
    assert (stats.unparsed, stats.parse_failure) == (1, 1)


def test_i2_rerun_adds_nothing_and_keeps_first_created(
    db: sqlite3.Connection, ingest: IngestFn, tmp_path: Path
) -> None:
    log = write(tmp_path / "auth.log", FIVE_LINES)
    ingest(log)
    stats = ingest(log, created="2027-01-01T00:00:00Z")
    assert (stats.inserted, stats.already_present) == (0, 5)
    created = db.execute('SELECT DISTINCT "event.created" FROM events').fetchall()
    assert (count(db), created) == (5, [(CREATED,)])


def test_i3_grown_file_adds_only_new_lines(
    db: sqlite3.Connection, ingest: IngestFn, tmp_path: Path
) -> None:
    log = write(tmp_path / "auth.log", FIVE_LINES)
    ingest(log)
    stats = ingest(write(log, [*FIVE_LINES, FAILED, ACCEPTED]))
    assert (stats.inserted, stats.already_present, count(db)) == (2, 5, 7)


def test_i4_rotated_copy_is_refused(
    db: sqlite3.Connection, ingest: IngestFn, tmp_path: Path
) -> None:
    ingest(write(tmp_path / "auth.log", FIVE_LINES))
    with pytest.raises(RotatedFileError):
        ingest(write(tmp_path / "auth.log.1", FIVE_LINES))
    assert (count(db), count(db, "ingested_files")) == (5, 1)


def test_i5_rotated_copy_is_refused_after_path_was_reused(
    db: sqlite3.Connection, ingest: IngestFn, tmp_path: Path
) -> None:
    # Fails if a new file at the same path overwrites the old hash.
    ingest(write(tmp_path / "auth.log", FIVE_LINES))
    ingest(write(tmp_path / "auth.log", [ACCEPTED, UNPARSED]))
    with pytest.raises(RotatedFileError):
        ingest(write(tmp_path / "auth.log.1", FIVE_LINES))
    assert (count(db), count(db, "ingested_files")) == (7, 2)


def test_i6_empty_lines_are_counted_but_not_stored(
    db: sqlite3.Connection, ingest: IngestFn, tmp_path: Path
) -> None:
    stats = ingest(write(tmp_path / "auth.log", [FAILED, "", ACCEPTED]))
    assert stored(db) == [(1, FAILED), (3, ACCEPTED)]
    assert (stats.lines_read, stats.empty) == (3, 1)


def test_i7_sql_in_log_content_is_stored_verbatim(
    db: sqlite3.Connection, ingest: IngestFn, tmp_path: Path
) -> None:
    user = "x'); DROP TABLE events;--\""
    line = FAILED.replace("webmaster", user)
    ingest(write(tmp_path / "auth.log", [line]))
    row = db.execute('SELECT "user.name", "event.original" FROM events').fetchone()
    assert row == (user, line)


def test_i8_invalid_utf8_is_kept_as_backslash_text(
    db: sqlite3.Connection, ingest: IngestFn, tmp_path: Path
) -> None:
    log = tmp_path / "auth.log"
    log.write_bytes(FAILED.encode().replace(b"webmaster", b"web\xffmaster") + b"\n")
    ingest(log)
    assert db.execute('SELECT "user.name" FROM events').fetchone() == (
        r"web\xffmaster",
    )


@pytest.mark.parametrize("line", [FAILED, UNPARSED], ids=["parsed", "with_nulls"])
def test_i9_row_reads_back_as_the_parsed_event(
    db: sqlite3.Connection, ingest: IngestFn, parse: ParseFn, tmp_path: Path, line: str
) -> None:
    log = write(tmp_path / "auth.log", [line])
    ingest(log)
    cursor = db.execute("SELECT * FROM events")
    names = [column[0] for column in cursor.description]
    row: dict[str, Any] = dict(zip(names, cursor.fetchone(), strict=True))
    for name in ("event.category", "tags"):
        row[name] = json.loads(row[name]) if row[name] is not None else None
    assert row == parse(line, file_path=str(log.resolve()))


def test_i10_failed_batch_rolls_back_and_rerun_completes(
    db: sqlite3.Connection, ingest: IngestFn, tmp_path: Path
) -> None:
    log = write(tmp_path / "auth.log", FIVE_LINES)
    # Fail on line 4, the second row of batch 2, so line 3 has to be undone too.
    db.execute(
        "CREATE TRIGGER disk_full BEFORE INSERT ON events "
        'WHEN NEW."sluicegate.log.line_number" = 4 '
        "BEGIN SELECT RAISE(ABORT, 'disk full'); END"
    )
    db.commit()
    with pytest.raises(sqlite3.Error, match="disk full"):
        ingest(log, batch_size=2)
    assert [number for number, _ in stored(db)] == [1, 2]

    db.execute("DROP TRIGGER disk_full")
    db.commit()
    stats = ingest(log, batch_size=2)
    assert (stats.inserted, stats.already_present, count(db)) == (3, 2, 5)


def test_i14_full_sample(db: sqlite3.Connection, ingest: IngestFn) -> None:
    # Expected counts come from grep on the file, not from the parser.
    stats = ingest(SAMPLE)
    outcomes = dict(
        db.execute('SELECT "event.outcome", count(*) FROM events GROUP BY 1')
    )
    assert outcomes == {"failure": 520, "success": 1, "unknown": 1479}
    assert (stats.lines_read, stats.inserted) == (2000, 2000)


def test_i15_odd_numbers_do_not_stop_the_run(
    db: sqlite3.Connection, ingest: IngestFn, tmp_path: Path
) -> None:
    lines = [
        FAILED,
        FAILED.replace("port 38926", "port 70000"),
        FAILED.replace("[24200]", f"[{'9' * 20}]"),
        ACCEPTED,
    ]
    stats = ingest(write(tmp_path / "auth.log", lines))
    assert stored(db) == list(enumerate(lines, start=1))
    assert (stats.unparsed, stats.parse_failure) == (1, 1)


def test_i16_lone_carriage_return_does_not_split_a_line(
    db: sqlite3.Connection, ingest: IngestFn, tmp_path: Path
) -> None:
    ingest(write(tmp_path / "auth.log", ["a\rb", "c"]))
    assert stored(db) == [(1, "a\rb"), (2, "c")]
