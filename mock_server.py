#!/usr/bin/env python3
"""
mock_server.py
Localhost HTTP bridge receiver for offline failover testing of ghost_agent.
Binds strictly to 127.0.0.1 and enforces payload size and JSON validation.
"""

from __future__ import annotations

import argparse
import json
import sys
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any, Dict, Tuple

DEFAULT_HOST = "127.0.0.1"
DEFAULT_PORT = 8787
MAX_BODY_BYTES = 65_536


def is_loopback_host(host: str) -> bool:
    """Return True only if host resolves strictly to a loopback address."""
    normalized = host.strip().lower()
    if normalized in ("", "localhost"):
        return True
    try:
        import ipaddress
        return ipaddress.ip_address(normalized).is_loopback
    except ValueError:
        return False


class BridgeMockHandler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    server_version = "GhostMockBridge/1.2"

    def log_message(self, format: str, *args: Any) -> None:
        return

    def _send_json(self, status_code: int, payload: Dict[str, Any]) -> None:
        raw = json.dumps(payload, separators=(",", ":"), sort_keys=True).encode("utf-8")
        self.send_response(status_code)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(raw)))
        self.send_header("Connection", "close")
        self.end_headers()
        self.wfile.write(raw)
        self.close_connection = True

    def do_GET(self) -> None:
        if self.path == "/health":
            self._send_json(200, {"ok": True, "service": "ghost_mock_bridge"})
            return
        self._send_json(404, {"ok": False, "error": "not_found"})

    def do_POST(self) -> None:
        if self.path != "/v1/bridge":
            self._send_json(404, {"ok": False, "error": "not_found"})
            return

        length_header = self.headers.get("Content-Length", "")
        try:
            content_length = int(length_header)
        except ValueError:
            self._send_json(400, {"ok": False, "error": "invalid_content_length"})
            return

        if content_length < 0:
            self._send_json(400, {"ok": False, "error": "negative_content_length"})
            return

        if content_length > MAX_BODY_BYTES:
            self._send_json(413, {"ok": False, "error": "payload_too_large", "max_bytes": MAX_BODY_BYTES})
            return

        body = self.rfile.read(content_length)
        try:
            parsed = json.loads(body.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError):
            self._send_json(400, {"ok": False, "error": "invalid_json"})
            return

        if not isinstance(parsed, dict):
            self._send_json(400, {"ok": False, "error": "json_object_required"})
            return

        self._send_json(
            200,
            {
                "ok": True,
                "accepted": True,
                "received_keys": sorted(parsed.keys()),
                "bytes": len(body),
            },
        )


def create_server(host: str = DEFAULT_HOST, port: int = DEFAULT_PORT) -> ThreadingHTTPServer:
    """Create a localhost-only ThreadingHTTPServer for bridge failover tests."""
    if not is_loopback_host(host):
        raise ValueError(f"Refusing non-loopback bind host: {host!r}")
    safe_host = "127.0.0.1" if host.strip().lower() in ("", "localhost") else host.strip()
    server = ThreadingHTTPServer((safe_host, port), BridgeMockHandler)
    server.daemon_threads = True
    return server


def parse_args(argv: list[str] | None = None) -> Tuple[str, int]:
    parser = argparse.ArgumentParser(description="Ghost Agent Local Mock Bridge Server")
    parser.add_argument("--host", default=DEFAULT_HOST, help="Bind address (defaults to 127.0.0.1)")
    parser.add_argument("--port", type=int, default=DEFAULT_PORT, help="TCP port (defaults to 8787)")
    args = parser.parse_args(argv)
    return args.host, args.port


def main(argv: list[str] | None = None) -> int:
    host, port = parse_args(argv)
    server = create_server(host=host, port=port)
    actual_host, actual_port = server.server_address
    print(json.dumps({"listening": True, "host": actual_host, "port": actual_port}), flush=True)
    try:
        server.serve_forever(poll_interval=0.25)
    except KeyboardInterrupt:
        pass
    finally:
        server.shutdown()
        server.server_close()
    return 0


if __name__ == "__main__":
    sys.exit(main())
