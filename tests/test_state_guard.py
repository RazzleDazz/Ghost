from pathlib import Path
import state_guard

def test_atomic_write_and_safe_load(tmp_path: Path) -> None:
    target = tmp_path / "queue_state.json"
    state_guard.atomic_write_json(target, {"queue": ["a", "b"], "cursor": 2})
    assert state_guard.load_json_safe(target) == {"queue": ["a", "b"], "cursor": 2}

def test_corrupt_json_falls_back_cleanly(tmp_path: Path) -> None:
    bad = tmp_path / "corrupt.json"
    bad.write_text("{bad-json", encoding="utf-8")
    assert state_guard.load_json_safe(bad, default={"ok": True}) == {"ok": True}

def test_prune_queue_bounds_length() -> None:
    assert state_guard.prune_queue([1, 2, 3, 4, 5], max_items=3) == [3, 4, 5]
    assert state_guard.prune_queue([1, 2], max_items=0) == []
