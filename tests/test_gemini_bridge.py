from __future__ import annotations

import json
import threading
import urllib.error
from pathlib import Path
from typing import Any, Dict, List

import pytest

import agent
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


def test_gemini_function_calling_multiturn_and_secret_hygiene(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    fake_secret = "AIzaSyTestFakeSecretKey1234567890ABCD"
    monkeypatch.setenv("GEMINI_API_KEY", fake_secret)

    captured_requests: List[Dict[str, Any]] = []
    responses = [
        _FakeHTTPResponse(
            200,
            {
                "candidates": [
                    {
                        "content": {
                            "role": "model",
                            "parts": [
                                {
                                    "functionCall": {
                                        "name": "run_security_audit",
                                        "args": {"dry_run": True},
                                    }
                                },
                                {
                                    "functionCall": {
                                        "name": "verify_audit_chain",
                                        "args": {},
                                    }
                                },
                            ],
                        }
                    }
                ]
            },
        ),
        _FakeHTTPResponse(
            200,
            {
                "candidates": [
                    {
                        "content": {
                            "role": "model",
                            "parts": [
                                {
                                    "text": "Audit complete: dry-run telemetry healthy and hash chain verified."
                                }
                            ],
                        }
                    }
                ]
            },
        ),
    ]

    def fake_urlopen(req: Any, timeout: float = 0.0) -> _FakeHTTPResponse:
        captured_requests.append(
            {
                "url": req.full_url,
                "headers": dict(req.header_items()),
                "body": json.loads((req.data or b"{}").decode("utf-8")),
                "timeout": timeout,
            }
        )
        return responses.pop(0)

    monkeypatch.setattr(autonomous_bridge.urllib.request, "urlopen", fake_urlopen)

    db_file = tmp_path / "ghost_events.db"
    log_dir = tmp_path / "logs"
    audit_file = tmp_path / "bridge_audit.log"
    state_file = tmp_path / "bridge_state.json"

    outcome = autonomous_bridge.run_gemini_function_calling(
        prompt="Run a read-only audit and verify the hash chain.",
        model="gemini-3.5-flash-lite",
        db_path=db_file,
        log_dir=log_dir,
        audit_log_path=audit_file,
        state_path=state_file,
        fallback_url=None,
        sleep_fn=lambda _: None,
    )

    assert outcome["ok"] is True
    assert outcome["mode"] == "gemini_function_calling"
    assert outcome["turns"] == 2
    assert len(outcome["tool_calls"]) == 2
    assert all(call["ok"] is True for call in outcome["tool_calls"])
    assert "hash chain verified" in outcome["response_text"]

    # API key must only go via x-goog-api-key header, never in URL query string
    assert len(captured_requests) == 2
    for req_info in captured_requests:
        assert fake_secret not in req_info["url"]
        assert "?key=" not in req_info["url"]
        lower_headers = {k.lower(): v for k, v in req_info["headers"].items()}
        assert lower_headers["x-goog-api-key"] == fake_secret

    # Turn 2 must carry functionResponse parts back to Gemini
    turn2_contents = captured_requests[1]["body"]["contents"]
    func_responses = turn2_contents[-1]["parts"]
    assert len(func_responses) == 2
    assert func_responses[0]["functionResponse"]["name"] == "run_security_audit"
    assert func_responses[1]["functionResponse"]["name"] == "verify_audit_chain"

    # Secret must never be persisted in outcome, audit log, state file, or DB
    assert fake_secret not in json.dumps(outcome)
    assert fake_secret not in audit_file.read_text(encoding="utf-8")
    assert fake_secret not in state_file.read_text(encoding="utf-8")
    if db_file.exists():
        assert fake_secret.encode("utf-8") not in db_file.read_bytes()


def test_tool_allowlist_and_strict_argument_validation(tmp_path: Path) -> None:
    res_unknown = autonomous_bridge.execute_allowed_tool("execute_shell", {"cmd": "id"})
    assert res_unknown["ok"] is False
    assert res_unknown["error"].startswith("unknown_tool:")

    res_extra = autonomous_bridge.execute_allowed_tool(
        "verify_audit_chain", {"db_path": "/etc/passwd"}, db_path=tmp_path / "ghost.db"
    )
    assert res_extra["ok"] is False
    assert res_extra["error"] == "unexpected_arguments:db_path"

    res_bad_type = autonomous_bridge.execute_allowed_tool(
        "run_security_audit", {"dry_run": "true"}, db_path=tmp_path / "ghost.db"
    )
    assert res_bad_type["ok"] is False
    assert res_bad_type["error"] == "invalid_argument_type:dry_run:expected_bool"

    res_int_bool = autonomous_bridge.execute_allowed_tool(
        "collect_network_snapshot", {"include_sockets": 1}
    )
    assert res_int_bool["ok"] is False
    assert res_int_bool["error"] == "invalid_argument_type:include_sockets:expected_bool"

    with pytest.raises(ValueError):
        autonomous_bridge._validate_model_name("../bad-model?key=leak")


def test_tool_fault_isolation_on_termux_permission_error(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    def boom() -> List[Dict[str, str]]:
        raise PermissionError("/proc/net/tcp denied")

    monkeypatch.setattr(agent, "collect_sockets", boom)
    res = autonomous_bridge.execute_allowed_tool(
        "collect_network_snapshot", {"include_sockets": True}
    )
    assert res["ok"] is False
    assert "PermissionError" in res["error"]


def test_missing_api_key_falls_back_to_loopback_mock_server(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.delenv("GEMINI_API_KEY", raising=False)
    server, thread, port = _start_loopback_mock()
    try:
        audit_file = tmp_path / "bridge_audit.log"
        outcome = autonomous_bridge.run_gemini_function_calling(
            prompt="Check device health",
            fallback_url=f"http://127.0.0.1:{port}/v1/bridge",
            audit_log_path=audit_file,
            sleep_fn=lambda _: None,
        )
        assert outcome["ok"] is False
        assert outcome["mode"] == "fallback_no_api_key"
        assert outcome["error"] == "GEMINI_API_KEY_not_set"
        assert outcome["fallback"]["delivered"] is True
        assert outcome["fallback"]["mode"] == "offline_mock_fallback"
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=2.0)


def test_gemini_retry_on_503_and_no_retry_with_redaction_on_403(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    fake_secret = "AIzaSyAnotherFakeSecret9876543210XYZ"
    monkeypatch.setenv("GEMINI_API_KEY", fake_secret)

    # 1) Retryable 503 then 200 success
    attempts = {"count": 0}

    def flaky_urlopen(req: Any, timeout: float = 0.0) -> _FakeHTTPResponse:
        attempts["count"] += 1
        if attempts["count"] == 1:
            raise urllib.error.HTTPError(req.full_url, 503, "Unavailable", {}, None)
        return _FakeHTTPResponse(
            200,
            {"candidates": [{"content": {"role": "model", "parts": [{"text": "Recovered"}]}}]},
        )

    monkeypatch.setattr(autonomous_bridge.urllib.request, "urlopen", flaky_urlopen)
    audit_file = tmp_path / "retry_audit.log"
    res_ok = autonomous_bridge.run_gemini_function_calling(
        prompt="Status?",
        max_retries=2,
        fallback_url=None,
        audit_log_path=audit_file,
        sleep_fn=lambda _: None,
    )
    assert res_ok["ok"] is True
    assert attempts["count"] == 2
    assert res_ok["response_text"] == "Recovered"

    # 2) Non-retryable HTTP 403 containing secret must not retry, must redact, and must fall back to loopback mock_server
    orig_urlopen = autonomous_bridge.urllib.request.urlopen
    fail_attempts = {"count": 0}

    def failing_gemini_urlopen(req: Any, timeout: float = 0.0) -> Any:
        if "generativelanguage.googleapis.com" in req.full_url:
            fail_attempts["count"] += 1
            raise urllib.error.HTTPError(
                f"{req.full_url}?key={fake_secret}",
                403,
                f"Forbidden for {fake_secret}",
                {},
                None,
            )
        return orig_urlopen(req, timeout=timeout)

    monkeypatch.setattr(autonomous_bridge.urllib.request, "urlopen", failing_gemini_urlopen)
    server, thread, port = _start_loopback_mock()
    try:
        err_audit = tmp_path / "err_audit.log"
        res_fail = autonomous_bridge.run_gemini_function_calling(
            prompt="Status?",
            max_retries=3,
            fallback_url=f"http://127.0.0.1:{port}/v1/bridge",
            audit_log_path=err_audit,
            sleep_fn=lambda _: None,
        )
        assert fail_attempts["count"] == 1
        assert res_fail["ok"] is False
        assert res_fail["mode"] == "fallback_gemini_error"
        assert res_fail["error"] == "http_403"
        assert res_fail["fallback"]["delivered"] is True
        assert fake_secret not in json.dumps(res_fail)
        assert fake_secret not in err_audit.read_text(encoding="utf-8")
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=2.0)

    # 3) URLError carrying a secret string must also be redacted
    def urlerror_gemini_urlopen(req: Any, timeout: float = 0.0) -> Any:
        if "generativelanguage.googleapis.com" in req.full_url:
            raise urllib.error.URLError(f"denied for key={fake_secret}")
        return orig_urlopen(req, timeout=timeout)

    monkeypatch.setattr(autonomous_bridge.urllib.request, "urlopen", urlerror_gemini_urlopen)
    urlerr_audit = tmp_path / "urlerr_audit.log"
    res_urlerr = autonomous_bridge.run_gemini_function_calling(
        prompt="Status?",
        max_retries=1,
        fallback_url=None,
        audit_log_path=urlerr_audit,
        sleep_fn=lambda _: None,
    )
    assert res_urlerr["ok"] is False
    assert fake_secret not in res_urlerr["error"]
    assert "[REDACTED]" in res_urlerr["error"]
    assert fake_secret not in urlerr_audit.read_text(encoding="utf-8")


def test_audit_log_rotation_and_redaction(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    fake_secret = "AIzaSyRotationSecretKey112233445566"
    monkeypatch.setenv("GEMINI_API_KEY", fake_secret)
    audit_file = tmp_path / "bridge_audit.log"
    audit_file.write_text("x" * 120, encoding="utf-8")

    autonomous_bridge.append_bridge_audit(
        {"event": "test", "detail": f"leaked {fake_secret}"},
        log_path=audit_file,
        max_bytes=64,
        backups=2,
    )
    assert (tmp_path / "bridge_audit.log.1").exists()
    active_text = audit_file.read_text(encoding="utf-8")
    assert fake_secret not in active_text
    assert "[REDACTED]" in active_text


def test_agent_cli_dry_run_makes_no_writes(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    db_file = tmp_path / "should_not_exist.db"
    log_dir = tmp_path / "no_logs"

    dry = agent.run_audit(db_path=db_file, log_dir=log_dir, dry_run=True)
    assert dry["dry_run"] is True
    assert not db_file.exists()
    assert not log_dir.exists()

    rc = agent.main(["--dry-run", "--db", str(db_file)])
    assert rc == 0
    assert not db_file.exists()
    captured = json.loads(capsys.readouterr().out)
    assert captured["dry_run"] is True
    assert "payload" in captured


def test_bridge_baseline_drift_and_health_storage_detail(tmp_path: Path) -> None:
    db_file = tmp_path / "bridge_drift.db"
    log_dir = tmp_path / "logs"

    # First audit -> no baseline yet
    agent.run_audit(db_path=db_file, log_dir=log_dir)
    first_drift = autonomous_bridge.execute_allowed_tool(
        "check_baseline_drift", {}, db_path=db_file
    )
    assert first_drift["ok"] is True
    assert first_drift["result"]["has_baseline"] is False

    # Second audit -> baseline exists
    agent.run_audit(db_path=db_file, log_dir=log_dir)
    second_drift = autonomous_bridge.execute_allowed_tool(
        "check_baseline_drift", {}, db_path=db_file
    )
    assert second_drift["ok"] is True
    assert second_drift["result"]["has_baseline"] is True

    # Health tool exposes structured storage_detail with low_storage_warning flag
    health = autonomous_bridge.execute_allowed_tool("check_device_health", {})
    assert health["ok"] is True
    assert "low_storage_warning" in health["result"]["storage_detail"]

