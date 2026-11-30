import sqlite3
from pathlib import Path

import ast_and_db_tools


def test_scan_detects_shell_true_and_handles_syntax_error(tmp_path: Path) -> None:
    (tmp_path / "shell_risk.py").write_text(
        "import subprocess\ndef run(cmd: str) -> None:\n    subprocess.run(cmd, shell=True)\n",
        encoding="utf-8",
    )
    (tmp_path / "broken_syntax.py").write_text("def broken(:\n    pass\n", encoding="utf-8")

    findings = ast_and_db_tools.scan_python_ast(tmp_path)
    calls = {(item["file"], item["call"]) for item in findings}
    assert ("shell_risk.py", "subprocess.run(shell=True)") in calls
    assert ("broken_syntax.py", "SyntaxError") in calls


def test_maintain_sqlite_creates_indexes_when_events_table_exists(tmp_path: Path) -> None:
    db_file = tmp_path / "events.db"
    conn = sqlite3.connect(str(db_file))
    try:
        conn.execute("CREATE TABLE events (id INTEGER PRIMARY KEY, timestamp TEXT, event_type TEXT);")
        conn.execute("INSERT INTO events (timestamp, event_type) VALUES ('2026-11-28T00:00:00Z', 'boot');")
        conn.commit()
    finally:
        conn.close()

    report = ast_and_db_tools.maintain_sqlite(db_file)
    assert report["integrity"] == "ok"
    assert report["indexed_events"] is True

    check_conn = sqlite3.connect(str(db_file))
    try:
        indexes = {row[1] for row in check_conn.execute("PRAGMA index_list(events);").fetchall()}
        assert "idx_events_timestamp" in indexes
        assert "idx_events_type" in indexes
    finally:
        check_conn.close()
