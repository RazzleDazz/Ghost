#!/usr/bin/env python3
"""
audit_log_guard.py
Bounded log rotation helper for bridge_audit.log on Termux/ARM64.
"""

from __future__ import annotations

import os
from pathlib import Path

DEFAULT_MAX_BYTES = 262_144
DEFAULT_BACKUPS = 3


def rotate_audit_log(
    log_path: str | Path = "bridge_audit.log",
    max_bytes: int = DEFAULT_MAX_BYTES,
    backups: int = DEFAULT_BACKUPS,
) -> bool:
    """Rotate log_path when its size exceeds max_bytes; returns True if rotated."""
    path = Path(log_path)
    if max_bytes <= 0 or not path.exists() or path.is_symlink():
        return False

    try:
        size = path.stat().st_size
    except OSError:
        return False

    if size <= max_bytes:
        return False

    if backups <= 0:
        path.write_text("", encoding="utf-8")
        return True

    oldest = Path(f"{path}.{backups}")
    if oldest.exists():
        oldest.unlink()

    for idx in range(backups - 1, 0, -1):
        src = Path(f"{path}.{idx}")
        dst = Path(f"{path}.{idx + 1}")
        if src.exists():
            src.replace(dst)

    path.replace(Path(f"{path}.1"))
    Path(os.fspath(path)).touch(exist_ok=True)
    return True
