from __future__ import annotations

import json
import threading
import urllib.error
from pathlib import Path
from typing import Any, Dict, List

import pytest

import autonomous_bridge
import mock_server


class _FakeHTTPResponse:
    def __init__(self, status: int, body: Dict[str, Any]) -> None:
        self.status = status
        self._raw = json.dumps(body).encode("utf-8")

    def read(self) -> bytes:
        return self._raw

    def __enter__(self) -> "_FakeHTTPResponse":
        return self

    def __exit__(self, exc_type: Any, exc: Any, tb: Any) -> bool:
        return False


def _start_loopback_mock():
    server = mock_server.create_server(host="127.0.0.1", port=0)
    _, port = server.server_address
    thread = threading.Thread(
        target=server.serve_forever, kwargs={"poll_interval": 0.05}, daemon=True
    )
    thread.start()
    return server, thread, port


def test_ollama_tool_schema_matches_allowlist() -> None:
    tools = autonomous_bridge.get_ollama_tool_declarations()
    names = [item["function"]["name"] for item in tools]
    gemini_names = [item["name"] for item in autonomous_bridge.GEMINI_TOOL_DECLARATIONS]
    assert names == gemini_names
    assert all(item["type"] == "function" for item in tools)
    assert all(item["function"]["parameters"]["type"] == "object" for item in tools)


def test_ollama_url_enforces_loopback_by_default() -> None:
    assert (
        autonomous_bridge._validate_ollama_url("http://127.0.0.1:11434/api/chat")
        == "http://127.0.0.1:11434/api/chat"
    )
    with pytest.raises(ValueError):
        autonomous_bridge._validate_ollama_url("http://192.168.1.50:11434/api/chat")
    assert (
        autonomous_bridge._validate_ollama_url(
            "http://192.168.1.50:11434/api/chat", allow_remote=True
        )
        == "http://192.168.1.50:11434/api/chat"
    )


def test_ollama_multiturn_function_calling_offline(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.delenv("GEMINI_API_KEY", raising=False)
    captured: List[Dict[str, Any]] = []
    responses = [
        _FakeHTTPResponse(
            200,
            {
                "message": {
                    "role": "assistant",
                    "content": "",
                    "tool_calls": [
                        {
                            "function": {
                                "name": "check_device_health",
                                "arguments": {},
                            }
                        },
                        {
                            "function": {
                                "name": "run_shell_evil",
                                "arguments": {"cmd": "rm -rf /"},
                            }
                        },
                    ],
                }
            },
        ),
        _FakeHTTPResponse(
            200,
            {
                "message": {
                    "role": "assistant",
                    "content": "Local offline health check passed; unauthorized tool was blocked.",
                }
            },
        ),
    ]

    def fake_urlopen(req: Any, timeout: float = 0.0) -> _FakeHTTPResponse:
        captured.append(
            {
                "url": req.full_url,
                "body": json.loads((req.data or b"{}").decode("utf-8")),
            }
        )
        return responses.pop(0)

    monkeypatch.setattr(autonomous_bridge.urllib.request, "urlopen", fake_urlopen)

    audit_file = tmp_path / "ollama_audit.log"
    state_file = tmp_path / "ollama_state.json"
    outcome = autonomous_bridge.run_ollama_function_calling(
        prompt="Run local offline health check",
        model="llama3.2:3b",
        db_path=tmp_path / "ghost.db",
        log_dir=tmp_path / "logs",
        audit_log_path=audit_file,
        state_path=state_file,
        fallback_url=None,
        sleep_fn=lambda _: None,
    )

    assert outcome["ok"] is True
    assert outcome["mode"] == "ollama_function_calling"
    assert outcome["turns"] == 2
    assert len(outcome["tool_calls"]) == 2
    assert outcome["tool_calls"][0]["name"] == "check_device_health"
    assert outcome["tool_calls"][0]["ok"] is True
    assert outcome["tool_calls"][1]["name"] == "run_shell_evil"
    assert outcome["tool_calls"][1]["ok"] is False
    assert "unknown_tool" in outcome["tool_calls"][1]["error"]
    assert "unauthorized tool was blocked" in outcome["response_text"]
    assert len(captured) == 2
    assert captured[0]["body"]["stream"] is False
    assert captured[1]["body"]["messages"][-1]["role"] == "tool"


def test_ollama_unreachable_falls_back_to_loopback_mock(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    orig_urlopen = autonomous_bridge.urllib.request.urlopen

    def fail_ollama_only(req: Any, timeout: float = 0.0) -> Any:
        if ":11434/" in req.full_url:
            raise urllib.error.URLError("ollama daemon offline")
        return orig_urlopen(req, timeout=timeout)

    monkeypatch.setattr(autonomous_bridge.urllib.request, "urlopen", fail_ollama_only)
    server, thread, port = _start_loopback_mock()
    try:
        outcome = autonomous_bridge.run_ollama_function_calling(
            prompt="Check health offline",
            fallback_url=f"http://127.0.0.1:{port}/v1/bridge",
            audit_log_path=tmp_path / "ollama_err.log",
            sleep_fn=lambda _: None,
        )
        assert outcome["ok"] is False
        assert outcome["mode"] == "fallback_ollama_error"
        assert outcome["fallback"]["delivered"] is True
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=2.0)
