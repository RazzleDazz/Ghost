#!/usr/bin/env python3
"""
maintenance.py
Termux/Linux storage hygiene, WAL compaction, and sanitized Markdown/JSON
audit digest generator for Ghost.
"""

from __future__ import annotations

import argparse
import json
import sys
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional

import agent
import ast_and_db_tools
import audit_log_guard
import autonomous_bridge

BASE_DIR = Path(__file__).resolve().parent


def prune_audit_json_logs(
    log_dir: Path = agent.LOG_DIR,
    keep: int = 50,
    dry_run: bool = False,
) -> Dict[str, Any]:
    """Keep at most `keep` newest audit_*.json files in log_dir; return reclaim metrics."""
    safe_keep = max(0, int(keep))
    if not log_dir.exists() or not log_dir.is_dir():
        return {"total_found": 0, "kept": 0, "removed": 0, "bytes_reclaimed": 0, "dry_run": dry_run}

    candidates = [
        p for p in log_dir.glob("audit_*.json")
        if p.is_file() and not p.is_symlink()
    ]
    candidates.sort(key=lambda p: (p.stat().st_mtime, p.name), reverse=True)
    to_remove = candidates[safe_keep:]

    removed = 0
    bytes_reclaimed = 0
    for path in to_remove:
        try:
            size = path.stat().st_size
            if not dry_run:
                path.unlink()
            removed += 1
            bytes_reclaimed += size
        except OSError:
            continue

    return {
        "total_found": len(candidates),
        "kept": len(candidates) - removed,
        "removed": removed,
        "bytes_reclaimed": bytes_reclaimed,
        "dry_run": dry_run,
    }


def prune_stale_audit_backups(
    audit_log_path: Path = autonomous_bridge.AUDIT_LOG_PATH,
    max_bytes: int = audit_log_guard.DEFAULT_MAX_BYTES,
    backups: int = audit_log_guard.DEFAULT_BACKUPS,
    dry_run: bool = False,
) -> Dict[str, Any]:
    """Rotate bridge_audit.log if over cap and remove backup indices older than `backups`."""
    safe_backups = max(0, int(backups))
    rotated = False
    if not dry_run:
        rotated = audit_log_guard.rotate_audit_log(
            audit_log_path, max_bytes=max_bytes, backups=safe_backups
        )

    extra_removed = 0
    bytes_reclaimed = 0
    parent = audit_log_path.parent
    prefix = f"{audit_log_path.name}."
    if parent.exists() and parent.is_dir():
        for item in sorted(parent.glob(f"{audit_log_path.name}.*")):
            if not item.is_file() or item.is_symlink():
                continue
            suffix = item.name[len(prefix):]
            if not suffix.isdigit():
                continue
            idx = int(suffix)
            if idx > safe_backups:
                try:
                    size = item.stat().st_size
                    if not dry_run:
                        item.unlink()
                    extra_removed += 1
                    bytes_reclaimed += size
                except OSError:
                    continue

    return {
        "rotated": rotated,
        "extra_backups_removed": extra_removed,
        "bytes_reclaimed": bytes_reclaimed,
        "dry_run": dry_run,
    }


def run_storage_hygiene(
    db_path: Path = agent.DB_PATH,
    log_dir: Path = agent.LOG_DIR,
    audit_log_path: Path = autonomous_bridge.AUDIT_LOG_PATH,
    keep_logs: int = 50,
    dry_run: bool = False,
) -> Dict[str, Any]:
    """Execute bounded log pruning, SQLite WAL maintenance, and hash-chain verification."""
    storage_before = agent.collect_storage_telemetry(target_path=db_path.parent if db_path.parent.exists() else BASE_DIR)
    json_prune = prune_audit_json_logs(log_dir=log_dir, keep=keep_logs, dry_run=dry_run)
    bridge_prune = prune_stale_audit_backups(audit_log_path=audit_log_path, dry_run=dry_run)

    db_report: Optional[Dict[str, Any]] = None
    chain_valid: Optional[bool] = None
    chain_count = 0
    chain_error: Optional[str] = None

    if db_path.exists():
        if not dry_run:
            db_report = ast_and_db_tools.maintain_sqlite(db_path)
        with agent.get_db_connection(db_path) as conn:
            agent.init_db(conn)
            chain_valid, chain_count, chain_error = agent.verify_hash_chain(conn)

    storage_after = agent.collect_storage_telemetry(target_path=db_path.parent if db_path.parent.exists() else BASE_DIR)
    total_reclaimed = json_prune["bytes_reclaimed"] + bridge_prune["bytes_reclaimed"]

    return {
        "timestamp_utc": datetime.now(timezone.utc).isoformat(),
        "dry_run": dry_run,
        "bytes_reclaimed": total_reclaimed,
        "json_logs": json_prune,
        "bridge_logs": bridge_prune,
        "db_maintenance": db_report,
        "hash_chain": {
            "checked": db_path.exists(),
            "valid": chain_valid,
            "event_count": chain_count,
            "error": chain_error,
        },
        "storage_before": storage_before,
        "storage_after": storage_after,
    }


def build_digest_data(
    db_path: Path = agent.DB_PATH,
    limit: int = 20,
) -> Dict[str, Any]:
    """Assemble a sanitized summary of recent Ghost security audits, integrity, and drift."""
    safe_limit = max(1, min(int(limit), 200))
    storage = agent.collect_storage_telemetry(target_path=db_path.parent if db_path.parent.exists() else BASE_DIR)

    if not db_path.exists():
        return {
            "generated_at_utc": datetime.now(timezone.utc).isoformat(),
            "db_present": False,
            "hash_chain": {"valid": True, "event_count": 0, "error": None},
            "baseline_drift": {"has_baseline": False, "drift_detected": False},
            "storage": storage,
            "recent_audits": [],
        }

    with agent.get_db_connection(db_path) as conn:
        agent.init_db(conn)
        chain_valid, chain_count, chain_error = agent.verify_hash_chain(conn)
        drift = agent.detect_baseline_drift(conn)
        rows = conn.execute(
            """
            SELECT id, timestamp_utc, event_type, payload_json, event_hash
            FROM audit_events
            WHERE event_type = 'security_audit'
            ORDER BY id DESC
            LIMIT ?;
            """,
            (safe_limit,),
        ).fetchall()

    recent: List[Dict[str, Any]] = []
    for row in rows:
        try:
            payload = json.loads(row["payload_json"])
        except json.JSONDecodeError:
            payload = {}
        bins = payload.get("binaries") or {}
        present_bins = sorted(k for k, v in bins.items() if v)
        ifaces = sorted(
            {
                item.get("interface", "")
                for item in (payload.get("interfaces") or [])
                if isinstance(item, dict) and item.get("interface")
            }
        )
        sockets = payload.get("listening_sockets") or []
        recent.append(
            {
                "id": row["id"],
                "timestamp_utc": row["timestamp_utc"],
                "hash_prefix": str(row["event_hash"])[:12],
                "throttled_low_battery": bool(payload.get("throttled_low_battery", False)),
                "interface_count": len(ifaces),
                "interfaces": ifaces,
                "listening_socket_count": len(sockets),
                "binary_count": len(present_bins),
            }
        )

    return {
        "generated_at_utc": datetime.now(timezone.utc).isoformat(),
        "db_present": True,
        "hash_chain": {
            "valid": chain_valid,
            "event_count": chain_count,
            "error": chain_error,
        },
        "baseline_drift": drift,
        "storage": storage,
        "recent_audits": recent,
    }


def render_digest_markdown(digest: Dict[str, Any]) -> str:
    """Render a sanitized Markdown security audit digest suitable for archiving or reporting."""
    chain = digest["hash_chain"]
    drift = digest["baseline_drift"]
    storage = digest["storage"]
    recent = digest["recent_audits"]

    chain_status = "VALID" if chain.get("valid") else f"ALERT ({chain.get('error')})"
    storage_line = (
        f"{storage.get('free_gb')} GB free / {storage.get('total_gb')} GB total "
        f"({storage.get('used_pct')}% used)"
        if storage.get("free_gb") is not None
        else "Unavailable"
    )
    if storage.get("low_storage_warning"):
        storage_line += f" — **LOW STORAGE WARNING (< {storage.get('threshold_gb')} GB)**"

    lines = [
        "# Ghost Security Audit Digest",
        "",
        f"- **Generated (UTC):** `{digest['generated_at_utc']}`",
        f"- **Hash Chain Integrity:** **{chain_status}** ({chain.get('event_count', 0)} total event(s))",
        f"- **Storage:** {storage_line}",
    ]

    if drift.get("has_baseline"):
        drift_flag = "DRIFT DETECTED" if drift.get("drift_detected") else "No drift"
        lines.append(
            f"- **Latest Baseline Comparison:** Event #{drift.get('previous_event_id')} -> "
            f"Event #{drift.get('latest_event_id')} (**{drift_flag}**)"
        )
        for label, key in (
            ("Binaries added", "binaries_added"),
            ("Binaries removed", "binaries_removed"),
            ("Interfaces added", "interfaces_added"),
            ("Interfaces removed", "interfaces_removed"),
            ("Sockets added", "sockets_added"),
            ("Sockets removed", "sockets_removed"),
        ):
            vals = drift.get(key) or []
            if vals:
                lines.append(f"  - {label}: `{', '.join(vals)}`")
    else:
        lines.append("- **Latest Baseline Comparison:** Not enough recorded audits yet (need >= 2).")

    lines.extend(["", "## Recent Security Audits", ""])
    if not recent:
        lines.append("_No recorded `security_audit` events found._")
    else:
        lines.append("| Event | Timestamp (UTC) | Hash | Interfaces | Sockets | Binaries |")
        lines.append("|---:|---|---|---:|---:|---:|")
        for item in recent:
            lines.append(
                f"| #{item['id']} | `{item['timestamp_utc']}` | `{item['hash_prefix']}` "
                f"| {item['interface_count']} | {item['listening_socket_count']} | {item['binary_count']} |"
            )

    lines.append("")
    return "\n".join(lines)


def main(argv: Optional[List[str]] = None) -> int:
    parser = argparse.ArgumentParser(
        description="Ghost Termux/Linux Storage Hygiene & Audit Digest Utility"
    )
    parser.add_argument(
        "--cleanup",
        action="store_true",
        help="Prune old audit JSON logs, rotate bridge backups, and compact SQLite WAL",
    )
    parser.add_argument(
        "--digest",
        action="store_true",
        help="Generate a sanitized security audit digest from ghost_events.db",
    )
    parser.add_argument(
        "--format",
        choices=("markdown", "json"),
        default="markdown",
        help="Output format for --digest (default: markdown)",
    )
    parser.add_argument(
        "--limit",
        type=int,
        default=20,
        help="Number of recent audits to include in --digest (default: 20)",
    )
    parser.add_argument(
        "--keep-logs",
        type=int,
        default=50,
        help="Max audit_*.json files to retain during --cleanup (default: 50)",
    )
    parser.add_argument(
        "--dry-run",
        action="store_true",
        help="Preview cleanup actions without deleting files or modifying SQLite",
    )
    parser.add_argument(
        "--db",
        type=Path,
        default=agent.DB_PATH,
        help="Path to SQLite database file",
    )
    parser.add_argument(
        "--log-dir",
        type=Path,
        default=agent.LOG_DIR,
        help="Path to timestamped audit JSON log directory",
    )
    parser.add_argument(
        "--output",
        type=Path,
        default=None,
        help="Optional output file path for --digest report",
    )
    args = parser.parse_args(argv)

    if not args.cleanup and not args.digest:
        args.digest = True

    if args.cleanup:
        report = run_storage_hygiene(
            db_path=args.db,
            log_dir=args.log_dir,
            keep_logs=args.keep_logs,
            dry_run=args.dry_run,
        )
        print(json.dumps(report, indent=2))
        if report["hash_chain"]["checked"] and report["hash_chain"]["valid"] is False:
            return 2

    if args.digest:
        digest = build_digest_data(db_path=args.db, limit=args.limit)
        rendered = (
            json.dumps(digest, indent=2) + "\n"
            if args.format == "json"
            else render_digest_markdown(digest)
        )
        if args.output:
            args.output.parent.mkdir(parents=True, exist_ok=True)
            args.output.write_text(rendered, encoding="utf-8")
            print(f"[OK] Wrote audit digest to {args.output}")
        else:
            print(rendered, end="" if rendered.endswith("\n") else "\n")

    return 0


if __name__ == "__main__":
    sys.exit(main())
