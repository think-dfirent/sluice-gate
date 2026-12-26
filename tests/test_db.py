"""Database schema tests. Every test uses a throwaway DB under tmp_path."""

import sqlite3

from sluicegate.models import SshEvent


def test_events_columns_match_model(db: sqlite3.Connection) -> None:
    # The DDL is hand-written, so nothing else stops it drifting from the model.
    columns = {row[1] for row in db.execute("PRAGMA table_info(events)")}
    aliases = {field.alias for field in SshEvent.model_fields.values()}
    assert columns == aliases
