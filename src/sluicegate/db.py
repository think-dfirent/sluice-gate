import sqlite3
from pathlib import Path

CREATE_SSH_EVENTS_TABLE = """
CREATE TABLE IF NOT EXISTS events(
    "event.id"   TEXT       NOT NULL PRIMARY KEY,
    "@timestamp"   TEXT      ,
    "event.created"   TEXT       NOT NULL,
    "event.kind"   TEXT       NOT NULL,
    "event.dataset"   TEXT       NOT NULL,
    "event.category"   TEXT,
    "event.action"   TEXT       NOT NULL,
    "event.outcome"   TEXT       NOT NULL,
    "host.name"   TEXT,
    "process.pid"   INTEGER,
    "user.name"   TEXT,
    "source.ip"   TEXT,
    "source.port"   INTEGER,
    "network.protocol"   TEXT,
    "system.auth.ssh.method"   TEXT,
    "sluicegate.ssh.repeat_count"   INTEGER,
    "tags"   TEXT       NOT NULL,
    "event.original"   TEXT       NOT NULL,
    "log.file.path"   TEXT       NOT NULL,
    "sluicegate.log.line_number"   INTEGER       NOT NULL
) STRICT;
"""
CREATE_INGESTED_FILES_TABLE = """
CREATE TABLE IF NOT EXISTS ingested_files(
    "first_line_hash" TEXT NOT NULL PRIMARY KEY,
    "log.file.path"    TEXT   NOT NULL, 

)  STRICT;
"""


def connect_db(db_path: Path) -> sqlite3.Connection:
    db_path.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(db_path, autocommit=True)
    conn.execute("PRAGMA journal_mode = WAL;")
    conn.execute("PRAGMA busy_timeout = 5000;")
    conn.autocommit = False
    return conn


def init_db(conn: sqlite3.Connection) -> None:
    conn.execute(CREATE_INGESTED_FILES_TABLE)
    conn.execute(CREATE_SSH_EVENTS_TABLE)
    conn.commit()
