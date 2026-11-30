#!/usr/bin/env python3
"""AST safety scanner & SQLite WAL checkpoint/maintenance utility for ghost_agent."""

from __future__ import annotations

import ast
import json
import sqlite3
from pathlib import Path
from typing import Any, Dict, List

BASE_DIR = Path(__file__).resolve().parent
DB_PATH = BASE_DIR / "ghost_events.db"

RISKY_CALLS = {"eval", "exec", "compile", "__import__"}
RISKY_ATTRS = {
    ("os", "system"),
    ("subprocess", "Popen"),
    ("pickle", "loads"),
    ("pickle", "load"),
    ("marshal", "loads"),
}


def _has_shell_true(call_node: ast.Call) -> bool:
    for kw in call_node.keywords:
        if kw.arg == "shell" and isinstance(kw.value, ast.Constant) and kw.value.value is True:
            return True
    return False


def scan_python_ast(target_dir: Path = BASE_DIR) -> List[Dict[str, Any]]:
    """Scan *.py files in target_dir for risky calls, unsafe deserialization, or shell=True."""
    findings: List[Dict[str, Any]] = []
    for py_file in sorted(target_dir.glob("*.py")):
        source = py_file.read_text(encoding="utf-8")
        try:
            tree = ast.parse(source, filename=str(py_file))
        except SyntaxError as exc:
            findings.append(
                {
                    "file": py_file.name,
                    "line": exc.lineno or 1,
                    "call": "SyntaxError",
                    "detail": exc.msg,
                }
            )
            continue

        for node in ast.walk(tree):
            if isinstance(node, ast.Call):
                if isinstance(node.func, ast.Name) and node.func.id in RISKY_CALLS:
                    findings.append({"file": py_file.name, "line": node.lineno, "call": node.func.id})
                elif isinstance(node.func, ast.Attribute) and isinstance(node.func.value, ast.Name):
                    pair = (node.func.value.id, node.func.attr)
                    if pair in RISKY_ATTRS:
                        findings.append({"file": py_file.name, "line": node.lineno, "call": f"{pair[0]}.{pair[1]}"})
                    elif pair == ("subprocess", "run") and _has_shell_true(node):
                        findings.append({"file": py_file.name, "line": node.lineno, "call": "subprocess.run(shell=True)"})
    return findings


def maintain_sqlite(db_path: Path = DB_PATH) -> Dict[str, Any]:
    """Configure busy timeout/indexing, checkpoint WAL, vacuum, and check SQLite integrity."""
    db_path.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(str(db_path), timeout=10.0)
    try:
        conn.execute("PRAGMA busy_timeout = 5000;")
        conn.execute("PRAGMA journal_mode = WAL;")
        has_events = (
            conn.execute(
                "SELECT 1 FROM sqlite_master WHERE type='table' AND name='events';"
            ).fetchone()
            is not None
        )
        if has_events:
            cols = {row[1] for row in conn.execute("PRAGMA table_info(events);").fetchall()}
            if "timestamp" in cols:
                conn.execute("CREATE INDEX IF NOT EXISTS idx_events_timestamp ON events(timestamp);")
            if "event_type" in cols:
                conn.execute("CREATE INDEX IF NOT EXISTS idx_events_type ON events(event_type);")
        wal_res = conn.execute("PRAGMA wal_checkpoint(TRUNCATE);").fetchone()
        conn.execute("PRAGMA incremental_vacuum(50);")
        integrity = conn.execute("PRAGMA integrity_check;").fetchone()[0]
        conn.commit()
        return {
            "wal_checkpoint": list(wal_res) if wal_res else [],
            "integrity": integrity,
            "indexed_events": bool(has_events),
        }
    finally:
        conn.close()


if __name__ == "__main__":
    print(json.dumps({"ast_findings": scan_python_ast(), "db_maintenance": maintain_sqlite()}, indent=2))
