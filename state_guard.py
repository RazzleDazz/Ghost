#!/usr/bin/env python3
from __future__ import annotations
import json, os, tempfile
from pathlib import Path
from typing import Any, Dict, List

DEFAULT_MAX_QUEUE_ITEMS = 250

def atomic_write_json(target_path: str | Path, payload: Dict[str, Any]) -> Path:
    path = Path(target_path)
    path.parent.mkdir(parents=True, exist_ok=True)
    raw = json.dumps(payload, indent=2, sort_keys=True) + "\n"
    fd, tmp_name = tempfile.mkstemp(prefix=".ghost_state_", suffix=".tmp", dir=str(path.parent))
    tmp_path = Path(tmp_name)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            f.write(raw)
            f.flush()
            os.fsync(f.fileno())
        os.replace(tmp_path, path)
    except Exception:
        if tmp_path.exists():
            try:
                tmp_path.unlink()
            except OSError:
                pass
        raise
    return path

def load_json_safe(target_path: str | Path, default: Dict[str, Any] | None = None) -> Dict[str, Any]:
    fallback = dict(default) if default is not None else {}
    path = Path(target_path)
    if not path.exists() or path.is_symlink():
        return fallback
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError, json.JSONDecodeError):
        return fallback
    return data if isinstance(data, dict) else fallback

def prune_queue(items: List[Any], max_items: int = DEFAULT_MAX_QUEUE_ITEMS) -> List[Any]:
    if max_items <= 0:
        return []
    return list(items[-max_items:]) if len(items) > max_items else list(items)
