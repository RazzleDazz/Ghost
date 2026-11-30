from pathlib import Path

import audit_log_guard


def test_rotate_audit_log_when_exceeding_cap(tmp_path: Path) -> None:
    log_file = tmp_path / "bridge_audit.log"
    log_file.write_text("x" * 200, encoding="utf-8")

    rotated = audit_log_guard.rotate_audit_log(log_file, max_bytes=100, backups=2)
    assert rotated is True
    assert log_file.exists()
    assert log_file.stat().st_size == 0
    assert (tmp_path / "bridge_audit.log.1").read_text(encoding="utf-8") == "x" * 200


def test_rotate_audit_log_skips_when_under_cap(tmp_path: Path) -> None:
    log_file = tmp_path / "bridge_audit.log"
    log_file.write_text("small", encoding="utf-8")

    assert audit_log_guard.rotate_audit_log(log_file, max_bytes=100, backups=2) is False
