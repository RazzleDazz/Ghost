from pathlib import Path

import audit_log_guard


def test_rotate_audit_log_shifts_backups_and_truncates_active(tmp_path: Path) -> None:
    log_file = tmp_path / "bridge_audit.log"
    (tmp_path / "bridge_audit.log.1").write_text("older-1", encoding="utf-8")
    (tmp_path / "bridge_audit.log.2").write_text("older-2", encoding="utf-8")
    log_file.write_text("latest-" * 50, encoding="utf-8")

    rotated = audit_log_guard.rotate_audit_log(log_file, max_bytes=64, backups=2)
    assert rotated is True
    assert log_file.exists()
    assert log_file.stat().st_size == 0
    assert (tmp_path / "bridge_audit.log.1").read_text(encoding="utf-8") == "latest-" * 50
    assert (tmp_path / "bridge_audit.log.2").read_text(encoding="utf-8") == "older-1"


def test_rotate_audit_log_handles_zero_backups_and_missing_file(tmp_path: Path) -> None:
    missing = tmp_path / "absent.log"
    assert audit_log_guard.rotate_audit_log(missing, max_bytes=10, backups=2) is False

    log_file = tmp_path / "bridge_audit.log"
    log_file.write_text("123456789012345", encoding="utf-8")
    assert audit_log_guard.rotate_audit_log(log_file, max_bytes=10, backups=0) is True
    assert log_file.read_text(encoding="utf-8") == ""
