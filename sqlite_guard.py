#!/usr/bin/env python3
"""
sqlite_guard.py
SQLite WAL configuration, indexing, and integrity checks for ghost_events.db
on Termux / Android ARM64.
"""

from __future__ import annotations

import re
import sqlite3
from pathlib import Path
from typing import Iterable, List, Tuple

DEFAULT_DB_PATH = "ghost_events.db"
DEFAULT_BUSY_TIMEOUT_MS = 5000
_SAFE_IDENT_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]{0,63}$")


def validate_identifier(name: str) -> str:
    """Validate SQL identifiers (table/column/index names) to prevent injection."""
    if not isinstance(name, str) or not _SAFE_IDENT_RE.match(name):
        raise ValueError(f"Unsafe SQL identifier: {name!r}")
    return name


def connect_db(
    db_path: str | Path = DEFAULT_DB_PATH,
    busy_timeout_ms: int = DEFAULT_BUSY_TIMEOUT_MS,
) -> sqlite3.Connection:
    """Open a SQLite connection tuned for concurrent Termux reads/writes."""
    path = Path(db_path)
    if path.is_symlink():
        raise ValueError(f"Refusing symlinked SQLite database path: {path}")
    path.parent.mkdir(parents=True, exist_ok=True)

    conn = sqlite3.connect(str(path), timeout=max(1.0, busy_timeout_ms / 1000.0))
    conn.row_factory = sqlite3.Row
    conn.execute(f"PRAGMA busy_timeout={int(busy_timeout_ms)};")
    conn.execute("PRAGMA journal_mode=WAL;")
    conn.execute("PRAGMA synchronous=NORMAL;")
    conn.execute("PRAGMA foreign_keys=ON;")
    return conn


def ensure_events_schema_and_indexes(
    conn: sqlite3.Connection,
    table_name: str = "events",
    indexed_columns: Iterable[str] = ("event_type", "created_at"),
) -> List[str]:
    """Ensure events table and indexes exist; return created index names."""
    safe_table = validate_identifier(table_name)
    created_indexes: List[str] = []

    with conn:
        conn.execute(
            f"""
            CREATE TABLE IF NOT EXISTS {safe_table} (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                event_type TEXT NOT NULL,
                source TEXT NOT NULL DEFAULT 'ghost_agent',
                payload_json TEXT NOT NULL DEFAULT '{{}}',
                created_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ', 'now'))
            );
            """
        )

        existing_cols = {
            row["name"] for row in conn.execute(f"PRAGMA table_info({safe_table});").fetchall()
        }
        for col in indexed_columns:
            safe_col = validate_identifier(col)
            if safe_col not in existing_cols:
                continue
            idx_name = validate_identifier(f"idx_{safe_table}_{safe_col}")
            conn.execute(
                f"CREATE INDEX IF NOT EXISTS {idx_name} ON {safe_table}({safe_col});"
            )
            created_indexes.append(idx_name)

    return created_indexes


def check_integrity_and_checkpoint(
    conn: sqlite3.Connection,
    checkpoint_wal: bool = True,
) -> Tuple[bool, List[str]]:
    """Run PRAGMA integrity_check and optional WAL truncate checkpoint."""
    rows = conn.execute("PRAGMA integrity_check;").fetchall()
    messages = [str(row[0]) for row in rows if row and row[0] is not None]
    healthy = len(messages) == 1 and messages[0].lower() == "ok"

    if healthy and checkpoint_wal:
        conn.execute("PRAGMA wal_checkpoint(TRUNCATE);")

    return healthy, messages
