from pathlib import Path

import pytest

import sqlite_guard


def test_schema_indexes_and_integrity_check(tmp_path: Path) -> None:
    db_file = tmp_path / "ghost_events.db"
    conn = sqlite_guard.connect_db(db_file)
    try:
        indexes = sqlite_guard.ensure_events_schema_and_indexes(conn)
        assert "idx_events_event_type" in indexes
        assert "idx_events_created_at" in indexes

        with conn:
            conn.execute(
                "INSERT INTO events (event_type, source, payload_json) VALUES (?, ?, ?);",
                ("heartbeat", "agent", '{"status":"ok"}'),
            )

        healthy, messages = sqlite_guard.check_integrity_and_checkpoint(conn)
        assert healthy is True
        assert messages == ["ok"]
    finally:
        conn.close()


def test_rejects_unsafe_sql_identifier() -> None:
    with pytest.raises(ValueError):
        sqlite_guard.validate_identifier("events; DROP TABLE events;--")
