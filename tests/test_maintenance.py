from __future__ import annotations

import json
from pathlib import Path

import agent
import maintenance


def test_prune_audit_json_logs_respects_dry_run_and_keep_limit(tmp_path: Path) -> None:
    log_dir = tmp_path / "logs"
    log_dir.mkdir()
    for idx in range(5):
        (log_dir / f"audit_20261230T00000{idx}Z.json").write_text('{"ok":true}\n', encoding="utf-8")

    dry = maintenance.prune_audit_json_logs(log_dir=log_dir, keep=2, dry_run=True)
    assert dry["total_found"] == 5
    assert dry["removed"] == 3
    assert len(list(log_dir.glob("audit_*.json"))) == 5

    live = maintenance.prune_audit_json_logs(log_dir=log_dir, keep=2, dry_run=False)
    assert live["kept"] == 2
    assert live["removed"] == 3
    assert live["bytes_reclaimed"] > 0
    assert len(list(log_dir.glob("audit_*.json"))) == 2


def test_prune_stale_audit_backups_removes_excess_indices(tmp_path: Path) -> None:
    audit_log = tmp_path / "bridge_audit.log"
    audit_log.write_text("small\n", encoding="utf-8")
    (tmp_path / "bridge_audit.log.1").write_text("keep-1", encoding="utf-8")
    (tmp_path / "bridge_audit.log.2").write_text("keep-2", encoding="utf-8")
    (tmp_path / "bridge_audit.log.4").write_text("drop-4", encoding="utf-8")
    (tmp_path / "bridge_audit.log.5").write_text("drop-5", encoding="utf-8")

    res = maintenance.prune_stale_audit_backups(audit_log, backups=2, dry_run=False)
    assert res["extra_backups_removed"] == 2
    assert res["bytes_reclaimed"] == len("drop-4") + len("drop-5")
    assert (tmp_path / "bridge_audit.log.1").exists()
    assert not (tmp_path / "bridge_audit.log.4").exists()


def test_run_storage_hygiene_and_digest_generation(tmp_path: Path) -> None:
    db_file = tmp_path / "ghost_events.db"
    log_dir = tmp_path / "logs"
    bridge_log = tmp_path / "bridge_audit.log"
    bridge_log.write_text("entry\n", encoding="utf-8")

    agent.run_audit(db_path=db_file, log_dir=log_dir)
    agent.run_audit(db_path=db_file, log_dir=log_dir)

    hygiene = maintenance.run_storage_hygiene(
        db_path=db_file,
        log_dir=log_dir,
        audit_log_path=bridge_log,
        keep_logs=1,
        dry_run=False,
    )
    assert hygiene["hash_chain"]["valid"] is True
    assert hygiene["hash_chain"]["event_count"] == 2
    assert hygiene["db_maintenance"]["integrity"] == "ok"
    assert hygiene["json_logs"]["kept"] == 1

    digest = maintenance.build_digest_data(db_path=db_file, limit=10)
    assert digest["db_present"] is True
    assert digest["hash_chain"]["valid"] is True
    assert digest["baseline_drift"]["has_baseline"] is True
    assert len(digest["recent_audits"]) == 2

    md = maintenance.render_digest_markdown(digest)
    assert "# Ghost Security Audit Digest" in md
    assert "**VALID**" in md
    assert "Event #1 -> Event #2" in md

    out_md = tmp_path / "weekly_digest.md"
    rc = maintenance.main(
        ["--digest", "--db", str(db_file), "--output", str(out_md)]
    )
    assert rc == 0
    assert out_md.exists()
    assert "# Ghost Security Audit Digest" in out_md.read_text(encoding="utf-8")

    rc_json = maintenance.main(["--digest", "--format", "json", "--db", str(db_file)])
    assert rc_json == 0


def test_digest_handles_missing_db_gracefully(tmp_path: Path) -> None:
    missing_db = tmp_path / "absent.db"
    digest = maintenance.build_digest_data(db_path=missing_db)
    assert digest["db_present"] is False
    assert digest["recent_audits"] == []
    md = maintenance.render_digest_markdown(digest)
    assert "No recorded `security_audit` events found" in md
