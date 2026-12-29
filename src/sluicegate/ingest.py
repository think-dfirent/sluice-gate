import hashlib
import json
import sqlite3
from collections.abc import Iterator
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Literal

from exceptions import BadInputError

from sluicegate.models import SshEvent
from sluicegate.parser import parse_line
from sluicegate.timestamps import YearResolver

BATCH_SIZE = 1000
RotationStatus = Literal["new", "rerun", "rotated", "new_after_rotation"]

COLUMNS = (
    "event.id",
    "@timestamp",
    "event.created",
    "event.kind",
    "event.dataset",
    "event.category",
    "event.action",
    "event.outcome",
    "host.name",
    "process.pid",
    "user.name",
    "source.ip",
    "source.port",
    "network.protocol",
    "system.auth.ssh.method",
    "sluicegate.ssh.repeat_count",
    "tags",
    "event.original",
    "log.file.path",
    "sluicegate.log.line_number",
)
JSON_COLUMNS = frozenset({"event.category", "tags"})


class RotatedFileError(Exception):
    """Raised when first_line_hash already exists under a different path."""


class InputFileError(BadInputError):
    """Raised when the input log file cannot be opened or read."""
class InvalidTimezoneError(BadInputError):
    """Raised when --tz is not a valid IANA timezone name."""

@dataclass
class IngestStats:
    lines_read: int = 0
    empty: int = 0
    unparsed: int = 0
    parse_failure: int = 0
    inserted: int = 0
    already_present: int = 0
    rotation_status: RotationStatus | None = None


def iter_records(path: Path) -> Iterator[tuple[int, str]]:
    try:
        with open(
            path, "r", encoding="utf-8", errors="backslashreplace", newline="\n"
        ) as file:
            for line_number, raw_line in enumerate(file, start=1):
                cleaned_line = raw_line.removesuffix("\n").removesuffix("\r")
                yield line_number, cleaned_line
    except OSError as exc:
        raise InputFileError(f"cannot open the input file {path}: {exc}") from exc


def hash_first_line(line: str) -> str:
    return hashlib.sha256(line.encode("utf-8")).hexdigest()


def event_to_row(event: SshEvent) -> tuple:
    data = event.model_dump(by_alias=True, mode="json")
    return tuple(
        json.dumps(data[col])
        if col in JSON_COLUMNS and data[col] is not None
        else data[col]
        for col in COLUMNS
    )


_COLS_SQL = ", ".join(f'"{col}"' for col in COLUMNS)
_PLACEHOLDERS = ", ".join("?" * len(COLUMNS))
INSERT_EVENT_SQL = (
    f"INSERT OR IGNORE INTO events ({_COLS_SQL}) VALUES ({_PLACEHOLDERS})"
)

INSERT_INGESTED_FILE_SQL = 'INSERT OR IGNORE INTO ingested_files ("first_line_hash", "log.file.path") VALUES (?, ?)'

PATH_BY_HASH_QUERY = (
    'SELECT "log.file.path" FROM ingested_files WHERE "first_line_hash" = ?'
)
PATH_EXISTS_QUERY = 'SELECT 1 FROM ingested_files WHERE "log.file.path"= ? LIMIT 1'


def classify_file(
    path: str, existing_path_for_hash: str | None, path_seen_before: bool
) -> RotationStatus:
    if path == existing_path_for_hash:
        return "rerun"
    if existing_path_for_hash is not None:
        return "rotated"
    if path_seen_before:
        return "new_after_rotation"
    return "new"


def _check_file_status(
    conn: sqlite3.Connection, resolved_path: str, first_hash: str
) -> tuple[RotationStatus, str | None]:

    row = conn.execute(PATH_BY_HASH_QUERY, (first_hash,)).fetchone()
    existing_path = row[0] if row is not None else None
    path_seen_before = (
        conn.execute(PATH_EXISTS_QUERY, (resolved_path,)).fetchone() is not None
    )
    status = classify_file(
        path=resolved_path,
        existing_path_for_hash=existing_path,
        path_seen_before=path_seen_before,
    )
    return status, existing_path


def _flush_batch(
    conn: sqlite3.Connection,
    batch: list[tuple],
    record_file: tuple[str, str] | None,
    stats: IngestStats,
) -> None:
    with conn:
        if batch:
            cursor = conn.executemany(INSERT_EVENT_SQL, batch)
        if record_file is not None:
            conn.execute(INSERT_INGESTED_FILE_SQL, record_file)
    if batch:
        stats.inserted += cursor.rowcount
        stats.already_present += len(batch) - cursor.rowcount
    batch.clear()


def ingest_file(
    path: Path,
    conn: sqlite3.Connection,
    resolver: YearResolver,
    *,
    batch_size: int = BATCH_SIZE,
    event_created: str | None = None,
) -> IngestStats:
    stats = IngestStats()
    file_hash: str | None = None
    record_file: tuple[str, str] | None = None
    batch: list[tuple] = []
    resolved_path = str(path.resolve())
    if event_created is None:
        event_created = datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%SZ")
    for line_number, line in iter_records(path):
        stats.lines_read += 1
        if not line.strip():
            stats.empty += 1
            continue
        if file_hash is None:
            file_hash = hash_first_line(line)
            status, existing_path = _check_file_status(
                conn=conn, resolved_path=resolved_path, first_hash=file_hash
            )
            stats.rotation_status = status
            if stats.rotation_status == "rotated":
                raise RotatedFileError(
                    f"Refusing to ingest rotated file {resolved_path!r}: "
                    f"first line matches already ingested {existing_path!r}"
                )
            if stats.rotation_status in ("new", "new_after_rotation"):
                record_file = file_hash, resolved_path
        event = parse_line(
            line=line,
            line_number=line_number,
            file_path=resolved_path,
            created=event_created,
            resolver=resolver,
        )
        if "_unparsed" in event.tags:
            stats.unparsed += 1
        if "_parse_failure" in event.tags:
            stats.parse_failure += 1

        batch.append(event_to_row(event))
        if len(batch) >= batch_size:
            _flush_batch(conn=conn, batch=batch, record_file=record_file, stats=stats)
            record_file = None

    _flush_batch(conn=conn, batch=batch, record_file=record_file, stats=stats)

    return stats
