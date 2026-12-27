from __future__ import annotations

import urllib.error
from email.message import Message
from typing import Any, Dict, List

import pytest

import agent
import zero_trust_check


class _FakeOpener:
    def __init__(self, exc: Exception) -> None:
        self._exc = exc

    def open(self, req: Any, timeout: float = 0.0) -> Any:
        raise self._exc


def _make_headers(mapping: Dict[str, str]) -> Message:
    msg = Message()
    for k, v in mapping.items():
        msg[k] = v
    return msg


def test_edge_zero_trust_passes_on_cloudflare_access_302(monkeypatch: pytest.MonkeyPatch) -> None:
    hdrs = _make_headers(
        {
            "Location": "https://zeroday.cloudflareaccess.com/cdn-cgi/access/login/admin.zerodayfixes.com",
            "Server": "cloudflare",
        }
    )
    err = urllib.error.HTTPError(
        "https://admin.zerodayfixes.com/health", 302, "Found", hdrs, None
    )
    monkeypatch.setattr(
        zero_trust_check.urllib.request, "build_opener", lambda *args: _FakeOpener(err)
    )
    res = zero_trust_check.check_edge_zero_trust("https://admin.zerodayfixes.com/health")
    assert res["ok"] is True
    assert res["status"] == 302
    assert res["verdict"] == "protected_by_cloudflare_access"
    assert res["redirect_host"] == "zeroday.cloudflareaccess.com"


def test_edge_zero_trust_flags_530_without_access_gate(monkeypatch: pytest.MonkeyPatch) -> None:
    hdrs = _make_headers({"Server": "cloudflare"})
    err = urllib.error.HTTPError(
        "https://admin.zerodayfixes.com/health", 530, "Origin Error", hdrs, None
    )
    monkeypatch.setattr(
        zero_trust_check.urllib.request, "build_opener", lambda *args: _FakeOpener(err)
    )
    res = zero_trust_check.check_edge_zero_trust("https://admin.zerodayfixes.com/health")
    assert res["ok"] is False
    assert res["status"] == 530
    assert res["verdict"] == "tunnel_offline_no_access_edge_gate"
    assert "remediation" in res


def test_edge_zero_trust_rejects_non_https() -> None:
    with pytest.raises(ValueError):
        zero_trust_check.check_edge_zero_trust("http://admin.zerodayfixes.com/health")


def test_local_loopback_binding_detects_wildcard_exposure(monkeypatch: pytest.MonkeyPatch) -> None:
    safe_sockets: List[Dict[str, str]] = [
        {"proto": "tcp", "local": "127.0.0.1:8787", "remote": "0.0.0.0:0", "state": "LISTEN"}
    ]
    monkeypatch.setattr(agent, "collect_sockets", lambda: safe_sockets)
    ok_res = zero_trust_check.check_local_loopback_binding(8787)
    assert ok_res["ok"] is True
    assert ok_res["non_loopback_exposed"] is False

    bad_sockets: List[Dict[str, str]] = [
        {"proto": "tcp", "local": "0.0.0.0:8787", "remote": "0.0.0.0:0", "state": "LISTEN"}
    ]
    monkeypatch.setattr(agent, "collect_sockets", lambda: bad_sockets)
    bad_res = zero_trust_check.check_local_loopback_binding(8787)
    assert bad_res["ok"] is False
    assert bad_res["non_loopback_exposed"] is True
