import json
import threading
import urllib.error
import urllib.request

import mock_server


def _start_test_server():
    server = mock_server.create_server(host="127.0.0.1", port=0)
    _, port = server.server_address
    thread = threading.Thread(target=server.serve_forever, kwargs={"poll_interval": 0.05}, daemon=True)
    thread.start()
    return server, thread, port


def test_mock_server_health_and_valid_bridge_post() -> None:
    server, thread, port = _start_test_server()
    try:
        with urllib.request.urlopen(f"http://127.0.0.1:{port}/health", timeout=2.0) as resp:
            assert resp.status == 200
            health = json.loads(resp.read().decode("utf-8"))
            assert health["ok"] is True

        payload = json.dumps({"message": "heartbeat"}).encode("utf-8")
        req = urllib.request.Request(
            f"http://127.0.0.1:{port}/v1/bridge",
            data=payload,
            headers={"Content-Type": "application/json"},
            method="POST",
        )
        with urllib.request.urlopen(req, timeout=2.0) as resp:
            assert resp.status == 200
            data = json.loads(resp.read().decode("utf-8"))
            assert data["ok"] is True
            assert data["accepted"] is True
            assert data["received_keys"] == ["message"]
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=2.0)


def test_mock_server_rejects_oversized_payload() -> None:
    server, thread, port = _start_test_server()
    try:
        oversized = json.dumps({"pad": "a" * (mock_server.MAX_BODY_BYTES + 128)}).encode("utf-8")
        req = urllib.request.Request(
            f"http://127.0.0.1:{port}/v1/bridge",
            data=oversized,
            headers={"Content-Type": "application/json"},
            method="POST",
        )
        try:
            urllib.request.urlopen(req, timeout=2.0)
            assert False, "Expected HTTP 413 for oversized payload"
        except urllib.error.HTTPError as exc:
            assert exc.code == 413
            body = json.loads(exc.read().decode("utf-8"))
            assert body["error"] == "payload_too_large"
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=2.0)
