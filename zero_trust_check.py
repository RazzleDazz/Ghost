#!/usr/bin/env python3
"""
zero_trust_check.py
Verifies that a local Ghost mock bridge is bound strictly to loopback
(127.0.0.1:8787) and that the public Cloudflare Zero Trust endpoint
(e.g., https://admin.zerodayfixes.com/health) enforces Cloudflare Access
at the edge (HTTP 302 -> *.cloudflareaccess.com) for unauthenticated requests.
"""

from __future__ import annotations

import argparse
import json
import sys
import urllib.error
import urllib.parse
import urllib.request
from typing import Any, Dict, Optional

import agent

DEFAULT_ADMIN_URL = "https://admin.zerodayfixes.com/health"
DEFAULT_LOCAL_PORT = 8787


class _NoRedirectHandler(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req: Any, fp: Any, code: int, msg: str, headers: Any, newurl: str) -> None:
        return None


def _is_cloudflare_access_redirect(location: str) -> bool:
    if not location:
        return False
    parsed = urllib.parse.urlparse(location)
    host = (parsed.hostname or "").lower()
    return parsed.scheme == "https" and (
        host.endswith(".cloudflareaccess.com") or host == "cloudflareaccess.com"
    )


def check_local_loopback_binding(port: int = DEFAULT_LOCAL_PORT) -> Dict[str, Any]:
    """Check listening TCP sockets for any non-loopback exposure on the target port."""
    sockets = agent.collect_sockets()
    port_suffix = f":{int(port)}"
    matching = [s for s in sockets if s.get("local", "").endswith(port_suffix)]
    exposed = [
        s
        for s in matching
        if not (
            s.get("local", "").startswith("127.0.0.1:")
            or s.get("local", "").startswith("[::1]:")
        )
    ]
    return {
        "port": int(port),
        "matching_sockets": matching,
        "non_loopback_exposed": bool(exposed),
        "exposed_sockets": exposed,
        "ok": not exposed,
    }


def check_edge_zero_trust(
    url: str = DEFAULT_ADMIN_URL,
    timeout: float = 6.0,
) -> Dict[str, Any]:
    """
    Send an unauthenticated HEAD/GET probe without following redirects and verify
    Cloudflare Access intercepts at the edge with 302 -> *.cloudflareaccess.com.
    """
    parsed = urllib.parse.urlparse(url)
    if parsed.scheme != "https" or not parsed.hostname:
        raise ValueError(f"Expected https URL for Zero Trust check, got: {url!r}")

    opener = urllib.request.build_opener(_NoRedirectHandler())
    req = urllib.request.Request(
        url,
        headers={"User-Agent": "GhostZeroTrustCheck/1.0"},
        method="HEAD",
    )

    status: Optional[int] = None
    location = ""
    server_header = ""
    error_detail: Optional[str] = None

    try:
        with opener.open(req, timeout=timeout) as resp:
            status = int(resp.status)
            location = str(resp.headers.get("Location", "") or "")
            server_header = str(resp.headers.get("Server", "") or "")
    except urllib.error.HTTPError as exc:
        status = int(exc.code)
        location = str(exc.headers.get("Location", "") or "") if exc.headers else ""
        server_header = str(exc.headers.get("Server", "") or "") if exc.headers else ""
    except (urllib.error.URLError, TimeoutError, OSError) as exc:
        error_detail = str(exc)

    if error_detail:
        return {
            "url": url,
            "ok": False,
            "status": status,
            "verdict": "unreachable",
            "detail": error_detail,
        }

    if status in (301, 302, 303, 307, 308) and _is_cloudflare_access_redirect(location):
        return {
            "url": url,
            "ok": True,
            "status": status,
            "server": server_header,
            "redirect_host": urllib.parse.urlparse(location).hostname,
            "verdict": "protected_by_cloudflare_access",
        }

    if status == 530:
        return {
            "url": url,
            "ok": False,
            "status": status,
            "server": server_header,
            "verdict": "tunnel_offline_no_access_edge_gate",
            "remediation": (
                "Attach a Cloudflare Access Self-Hosted Application to this exact hostname "
                "so unauthenticated traffic redirects (302) at the edge even when cloudflared is stopped."
            ),
        }

    if status == 200:
        return {
            "url": url,
            "ok": False,
            "status": status,
            "server": server_header,
            "verdict": "exposed_without_access_gate",
            "remediation": "Origin responded 200 without Cloudflare Access authentication; lock down Access policy immediately.",
        }

    return {
        "url": url,
        "ok": False,
        "status": status,
        "server": server_header,
        "location": location,
        "verdict": "unexpected_edge_response",
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Ghost Zero Trust Edge & Loopback Verifier")
    parser.add_argument(
        "--url",
        default=DEFAULT_ADMIN_URL,
        help=f"Public Zero Trust endpoint to probe (default: {DEFAULT_ADMIN_URL})",
    )
    parser.add_argument(
        "--port",
        type=int,
        default=DEFAULT_LOCAL_PORT,
        help=f"Local mock server TCP port to verify loopback-only bind (default: {DEFAULT_LOCAL_PORT})",
    )
    parser.add_argument(
        "--skip-remote",
        action="store_true",
        help="Skip remote HTTPS edge check (offline loopback check only)",
    )
    args = parser.parse_args(argv)

    local_res = check_local_loopback_binding(port=args.port)
    remote_res = None if args.skip_remote else check_edge_zero_trust(url=args.url)
    overall_ok = local_res["ok"] and (True if remote_res is None else remote_res["ok"])

    output = {
        "ok": overall_ok,
        "local_loopback": local_res,
        "remote_zero_trust": remote_res,
    }
    print(json.dumps(output, indent=2))
    return 0 if overall_ok else 1


if __name__ == "__main__":
    sys.exit(main())
