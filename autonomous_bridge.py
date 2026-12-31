#!/usr/bin/env python3
"""
ghost_agent/autonomous_bridge.py
Resilient bridge dispatcher and Gemini structured function-calling client
for Termux / Android ARM64.
"""

from __future__ import annotations

import argparse
import json
import os
import random
import re
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional

import agent
import ast_and_db_tools
import audit_log_guard
import mock_server
import state_guard

BASE_DIR = Path(__file__).resolve().parent
AUDIT_LOG_PATH = Path(os.environ.get("GHOST_BRIDGE_AUDIT_LOG", BASE_DIR / "bridge_audit.log"))
STATE_FILE_PATH = Path(os.environ.get("GHOST_BRIDGE_STATE_PATH", BASE_DIR / "bridge_state.json"))
DEFAULT_MOCK_URL = "http://127.0.0.1:8787/v1/bridge"
DEFAULT_GEMINI_MODEL = "gemini-3.5-flash-lite"
DEFAULT_OLLAMA_URL = "http://127.0.0.1:11434/api/chat"
DEFAULT_OLLAMA_MODEL = "llama3.2"
GEMINI_API_BASE = "https://generativelanguage.googleapis.com/v1beta/models"
MAX_TOOL_RESULT_BYTES = 16_384
MAX_FUNCTION_TURNS = 5

_SAFE_MODEL_RE = re.compile(r"^[A-Za-z0-9._-]{1,64}$")
_SAFE_OLLAMA_MODEL_RE = re.compile(r"^[A-Za-z0-9._:/-]{1,96}$")
_GOOGLE_API_KEY_RE = re.compile(r"AIza[0-9A-Za-z_-]{20,}")
_QUERY_KEY_RE = re.compile(r"([?&]key=)[^&\s]+", re.IGNORECASE)
_RETRYABLE_HTTP_CODES = {429, 500, 502, 503, 504}

SYSTEM_INSTRUCTION = (
    "You are Ghost, a hardened local security auditor running in Termux on Android ARM64. "
    "Use only the declared read-only/maintenance security tools to answer questions accurately. "
    "Never ask for, print, or store API keys or credentials."
)

GEMINI_TOOL_DECLARATIONS: List[Dict[str, Any]] = [
    {
        "name": "run_security_audit",
        "description": (
            "Run a local Ghost security audit sweep (interfaces, listening sockets, "
            "available security binaries, and battery status). Defaults to dry_run=true."
        ),
        "parameters": {
            "type": "OBJECT",
            "properties": {
                "dry_run": {
                    "type": "BOOLEAN",
                    "description": "When true, collect telemetry without writing to SQLite or log files.",
                }
            },
        },
    },
    {
        "name": "verify_audit_chain",
        "description": "Verify SHA-256 cryptographic hash-chain integrity of ghost_events.db.",
        "parameters": {
            "type": "OBJECT",
            "properties": {},
        },
    },
    {
        "name": "collect_network_snapshot",
        "description": "Enumerate local network interfaces and optionally rootless /proc/net listening sockets.",
        "parameters": {
            "type": "OBJECT",
            "properties": {
                "include_sockets": {
                    "type": "BOOLEAN",
                    "description": "Include listening TCP/UDP socket entries from /proc/net.",
                }
            },
        },
    },
    {
        "name": "check_device_health",
        "description": "Check Termux battery telemetry, available security binaries, and local disk storage.",
        "parameters": {
            "type": "OBJECT",
            "properties": {},
        },
    },
    {
        "name": "scan_codebase_ast",
        "description": "Run Python AST static safety scan on the Ghost repository for risky calls or shell=True.",
        "parameters": {
            "type": "OBJECT",
            "properties": {},
        },
    },
    {
        "name": "maintain_event_db",
        "description": "Run SQLite WAL checkpoint, incremental vacuum, and PRAGMA integrity_check on ghost_events.db.",
        "parameters": {
            "type": "OBJECT",
            "properties": {},
        },
    },
    {
        "name": "check_baseline_drift",
        "description": "Compare the two latest security_audit events in ghost_events.db for added/removed binaries, interfaces, or listening sockets.",
        "parameters": {
            "type": "OBJECT",
            "properties": {},
        },
    },
]

_TOOL_ARG_SCHEMAS: Dict[str, Dict[str, type]] = {
    "run_security_audit": {"dry_run": bool},
    "verify_audit_chain": {},
    "collect_network_snapshot": {"include_sockets": bool},
    "check_device_health": {},
    "scan_codebase_ast": {},
    "maintain_event_db": {},
    "check_baseline_drift": {},
}


def sanitize_text(text: str, extra_secrets: Optional[List[str]] = None) -> str:
    """Redact GEMINI_API_KEY values and API key patterns from text before logging or output."""
    cleaned = str(text)
    env_key = os.environ.get("GEMINI_API_KEY", "").strip()
    secrets: List[str] = []
    if env_key:
        secrets.append(env_key)
    if extra_secrets:
        secrets.extend(s.strip() for s in extra_secrets if s and s.strip())

    for secret in secrets:
        if len(secret) >= 6:
            cleaned = cleaned.replace(secret, "[REDACTED]")
    cleaned = _GOOGLE_API_KEY_RE.sub("[REDACTED]", cleaned)
    cleaned = _QUERY_KEY_RE.sub(r"\1[REDACTED]", cleaned)
    return cleaned


def sanitize_value(value: Any, extra_secrets: Optional[List[str]] = None) -> Any:
    """Recursively sanitize dicts, lists, and strings to prevent secret leakage."""
    if isinstance(value, str):
        return sanitize_text(value, extra_secrets=extra_secrets)
    if isinstance(value, dict):
        return {
            sanitize_text(str(k), extra_secrets=extra_secrets): sanitize_value(
                v, extra_secrets=extra_secrets
            )
            for k, v in value.items()
        }
    if isinstance(value, list):
        return [sanitize_value(item, extra_secrets=extra_secrets) for item in value]
    if isinstance(value, tuple):
        return [sanitize_value(item, extra_secrets=extra_secrets) for item in value]
    return value


def compute_backoff_seconds(
    attempt: int,
    base_delay: float = 0.5,
    max_delay: float = 8.0,
    jitter: float = 0.25,
) -> float:
    exp_delay = min(base_delay * (2 ** max(attempt, 0)), max_delay)
    return round(exp_delay + random.uniform(0.0, max(jitter, 0.0)), 4)


def append_bridge_audit(
    entry: Dict[str, Any],
    log_path: Path = AUDIT_LOG_PATH,
    max_bytes: int = audit_log_guard.DEFAULT_MAX_BYTES,
    backups: int = audit_log_guard.DEFAULT_BACKUPS,
) -> None:
    log_path.parent.mkdir(parents=True, exist_ok=True)
    audit_log_guard.rotate_audit_log(log_path, max_bytes=max_bytes, backups=backups)
    sanitized_entry = sanitize_value(entry)
    record = {
        "timestamp_utc": datetime.now(timezone.utc).isoformat(),
        **sanitized_entry,
    }
    line = (json.dumps(record, sort_keys=True, separators=(",", ":")) + "\n").encode("utf-8")
    fd = os.open(str(log_path), os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o600)
    try:
        os.write(fd, line)
    finally:
        os.close(fd)


def _record_bridge_state(
    summary: Dict[str, Any],
    state_path: Optional[Path] = None,
) -> None:
    if state_path is None:
        return
    try:
        current = state_guard.load_json_safe(state_path, default={"history": []})
        history = current.get("history")
        if not isinstance(history, list):
            history = []
        history.append(
            sanitize_value(
                {
                    "timestamp_utc": datetime.now(timezone.utc).isoformat(),
                    **summary,
                }
            )
        )
        current["history"] = state_guard.prune_queue(history)
        state_guard.atomic_write_json(state_path, current)
    except OSError:
        return


class _HTTPResult:
    def __init__(self, status: int, body: str, latency_ms: float) -> None:
        self.status = status
        self.body = body
        self.latency_ms = latency_ms


def _post_json(
    url: str,
    payload: Dict[str, Any],
    timeout: float = 3.0,
    headers: Optional[Dict[str, str]] = None,
) -> _HTTPResult:
    data = json.dumps(payload).encode("utf-8")
    req_headers = {"Content-Type": "application/json"}
    if headers:
        req_headers.update(headers)
    req = urllib.request.Request(
        url,
        data=data,
        headers=req_headers,
        method="POST",
    )
    start = time.monotonic()
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        body = resp.read().decode("utf-8", errors="replace")
        latency_ms = round((time.monotonic() - start) * 1000.0, 2)
        return _HTTPResult(status=resp.status, body=body, latency_ms=latency_ms)


def dispatch_with_failover(
    payload: Dict[str, Any],
    primary_url: Optional[str] = None,
    fallback_url: str = DEFAULT_MOCK_URL,
    max_retries: int = 3,
    base_delay: float = 0.5,
    max_delay: float = 8.0,
    timeout: float = 3.0,
    audit_log_path: Path = AUDIT_LOG_PATH,
    sleep_fn: Any = time.sleep,
) -> Dict[str, Any]:
    targets: list[tuple[str, str]] = []
    if primary_url:
        targets.append(("primary", primary_url))
    if fallback_url:
        targets.append(("offline_mock_fallback", fallback_url))

    last_error = "no_target_configured"
    safe_payload = sanitize_value(payload)

    for mode, url in targets:
        for attempt in range(max_retries):
            try:
                resp = _post_json(url, safe_payload, timeout=timeout)
                if 200 <= resp.status < 300:
                    result = {
                        "delivered": True,
                        "mode": mode,
                        "url": sanitize_text(url),
                        "attempt": attempt + 1,
                        "status": resp.status,
                        "latency_ms": resp.latency_ms,
                    }
                    append_bridge_audit({"event": "bridge_dispatch_ok", **result}, audit_log_path)
                    return result
                last_error = f"http_{resp.status}"
            except (urllib.error.URLError, TimeoutError, OSError) as exc:
                last_error = sanitize_text(str(exc))

            append_bridge_audit(
                {
                    "event": "bridge_dispatch_retry",
                    "mode": mode,
                    "url": sanitize_text(url),
                    "attempt": attempt + 1,
                    "max_retries": max_retries,
                    "error": last_error,
                },
                audit_log_path,
            )

            if attempt < max_retries - 1:
                delay = compute_backoff_seconds(
                    attempt=attempt,
                    base_delay=base_delay,
                    max_delay=max_delay,
                )
                sleep_fn(delay)

    fail_result = {
        "delivered": False,
        "mode": "exhausted",
        "fallback_url": sanitize_text(fallback_url),
        "error": sanitize_text(last_error),
    }
    append_bridge_audit({"event": "bridge_dispatch_failed", **fail_result}, audit_log_path)
    return fail_result


def _validate_tool_args(tool_name: str, raw_args: Any) -> tuple[bool, Dict[str, Any], Optional[str]]:
    if tool_name not in _TOOL_ARG_SCHEMAS:
        return False, {}, f"unknown_tool:{tool_name}"
    if raw_args is None:
        args: Dict[str, Any] = {}
    elif isinstance(raw_args, dict):
        args = dict(raw_args)
    else:
        return False, {}, "invalid_arguments:expected_object"

    schema = _TOOL_ARG_SCHEMAS[tool_name]
    unexpected = sorted(set(args.keys()) - set(schema.keys()))
    if unexpected:
        return False, {}, f"unexpected_arguments:{','.join(unexpected)}"

    validated: Dict[str, Any] = {}
    for key, expected_type in schema.items():
        if key not in args:
            continue
        val = args[key]
        if expected_type is bool:
            if type(val) is not bool:
                return False, {}, f"invalid_argument_type:{key}:expected_bool"
        elif not isinstance(val, expected_type):
            return False, {}, f"invalid_argument_type:{key}"
        validated[key] = val

    return True, validated, None


def _bound_tool_payload(payload: Dict[str, Any], max_bytes: int = MAX_TOOL_RESULT_BYTES) -> Dict[str, Any]:
    sanitized = sanitize_value(payload)
    encoded = json.dumps(sanitized, sort_keys=True, separators=(",", ":")).encode("utf-8")
    if len(encoded) <= max_bytes:
        return sanitized
    preview = encoded[: max(256, max_bytes - 256)].decode("utf-8", errors="ignore")
    return {
        "ok": bool(sanitized.get("ok", True)),
        "tool": sanitized.get("tool", ""),
        "truncated": True,
        "original_bytes": len(encoded),
        "preview": preview,
    }


def execute_allowed_tool(
    tool_name: str,
    raw_args: Any = None,
    db_path: Path = agent.DB_PATH,
    log_dir: Path = agent.LOG_DIR,
    base_dir: Path = BASE_DIR,
) -> Dict[str, Any]:
    """Validate and execute one allowlisted local Ghost tool with strict fault isolation."""
    valid, args, err = _validate_tool_args(tool_name, raw_args)
    if not valid:
        return {"ok": False, "tool": sanitize_text(str(tool_name)), "error": err}

    try:
        if tool_name == "run_security_audit":
            dry_run = args.get("dry_run", True)
            data = agent.run_audit(db_path=db_path, log_dir=log_dir, dry_run=dry_run)
            result: Dict[str, Any] = {"ok": True, "tool": tool_name, "result": data}
        elif tool_name == "verify_audit_chain":
            with agent.get_db_connection(db_path) as conn:
                agent.init_db(conn)
                chain_ok, count, chain_err = agent.verify_hash_chain(conn)
            result = {
                "ok": True,
                "tool": tool_name,
                "result": {
                    "valid": chain_ok,
                    "event_count": count,
                    "error": chain_err,
                },
            }
        elif tool_name == "collect_network_snapshot":
            include_sockets = args.get("include_sockets", True)
            result = {
                "ok": True,
                "tool": tool_name,
                "result": {
                    "interfaces": agent.collect_interfaces(),
                    "listening_sockets": agent.collect_sockets() if include_sockets else [],
                },
            }
        elif tool_name == "check_device_health":
            result = {
                "ok": True,
                "tool": tool_name,
                "result": {
                    "battery": agent.get_battery_telemetry(),
                    "binaries": agent.collect_security_binaries(),
                    "storage": agent.check_storage_metrics(dry_run=False),
                    "storage_detail": agent.collect_storage_telemetry(),
                },
            }
        elif tool_name == "scan_codebase_ast":
            findings = ast_and_db_tools.scan_python_ast(base_dir)
            result = {
                "ok": True,
                "tool": tool_name,
                "result": {
                    "finding_count": len(findings),
                    "findings": findings,
                },
            }
        elif tool_name == "maintain_event_db":
            report = ast_and_db_tools.maintain_sqlite(db_path)
            result = {"ok": True, "tool": tool_name, "result": report}
        elif tool_name == "check_baseline_drift":
            with agent.get_db_connection(db_path) as conn:
                agent.init_db(conn)
                drift = agent.detect_baseline_drift(conn)
            result = {"ok": True, "tool": tool_name, "result": drift}
        else:
            return {"ok": False, "tool": sanitize_text(str(tool_name)), "error": "unknown_tool"}
    except Exception as exc:
        return {
            "ok": False,
            "tool": tool_name,
            "error": sanitize_text(f"{type(exc).__name__}: {exc}"),
        }

    return _bound_tool_payload(result)


def _validate_model_name(model: str) -> str:
    candidate = (model or DEFAULT_GEMINI_MODEL).strip()
    if not _SAFE_MODEL_RE.match(candidate):
        raise ValueError(f"Unsafe Gemini model identifier: {candidate!r}")
    return candidate


def _call_gemini_generate_content(
    model: str,
    api_key: str,
    request_body: Dict[str, Any],
    timeout: float = 15.0,
    max_retries: int = 2,
    base_delay: float = 0.5,
    max_delay: float = 8.0,
    audit_log_path: Path = AUDIT_LOG_PATH,
    sleep_fn: Callable[[float], None] = time.sleep,
) -> Dict[str, Any]:
    safe_model = _validate_model_name(model)
    url = f"{GEMINI_API_BASE}/{safe_model}:generateContent"
    headers = {"x-goog-api-key": api_key}
    last_error = "gemini_request_failed"

    for attempt in range(max(1, max_retries)):
        try:
            resp = _post_json(url, request_body, timeout=timeout, headers=headers)
            if 200 <= resp.status < 300:
                parsed = json.loads(resp.body)
                if not isinstance(parsed, dict):
                    raise ValueError("gemini_invalid_json_root")
                return parsed
            last_error = f"http_{resp.status}"
            retryable = resp.status in _RETRYABLE_HTTP_CODES
        except urllib.error.HTTPError as exc:
            last_error = sanitize_text(f"http_{exc.code}", extra_secrets=[api_key])
            retryable = exc.code in _RETRYABLE_HTTP_CODES
        except (urllib.error.URLError, TimeoutError, OSError, json.JSONDecodeError, ValueError) as exc:
            last_error = sanitize_text(str(exc), extra_secrets=[api_key])
            retryable = not isinstance(exc, (json.JSONDecodeError, ValueError))

        append_bridge_audit(
            {
                "event": "gemini_call_error",
                "model": safe_model,
                "attempt": attempt + 1,
                "max_retries": max(1, max_retries),
                "retryable": retryable,
                "error": last_error,
            },
            audit_log_path,
        )

        if not retryable or attempt >= max(1, max_retries) - 1:
            break

        sleep_fn(compute_backoff_seconds(attempt=attempt, base_delay=base_delay, max_delay=max_delay))

    raise RuntimeError(last_error)


def _extract_candidate_content(response_json: Dict[str, Any]) -> tuple[Dict[str, Any], List[Dict[str, Any]], List[str]]:
    candidates = response_json.get("candidates")
    if not isinstance(candidates, list) or not candidates:
        raise ValueError("gemini_no_candidates")
    first = candidates[0]
    if not isinstance(first, dict):
        raise ValueError("gemini_invalid_candidate")
    content = first.get("content")
    if not isinstance(content, dict):
        raise ValueError("gemini_missing_content")
    parts = content.get("parts")
    if not isinstance(parts, list):
        parts = []

    function_calls: List[Dict[str, Any]] = []
    texts: List[str] = []
    for part in parts:
        if not isinstance(part, dict):
            continue
        if isinstance(part.get("functionCall"), dict):
            function_calls.append(part["functionCall"])
        elif isinstance(part.get("text"), str) and part["text"].strip():
            texts.append(part["text"].strip())

    model_content = {"role": content.get("role", "model"), "parts": parts}
    return model_content, function_calls, texts


def run_gemini_function_calling(
    prompt: str,
    model: Optional[str] = None,
    max_turns: int = 3,
    max_retries: int = 2,
    timeout: float = 15.0,
    fallback_url: Optional[str] = DEFAULT_MOCK_URL,
    db_path: Path = agent.DB_PATH,
    log_dir: Path = agent.LOG_DIR,
    base_dir: Path = BASE_DIR,
    audit_log_path: Path = AUDIT_LOG_PATH,
    state_path: Optional[Path] = None,
    sleep_fn: Callable[[float], None] = time.sleep,
) -> Dict[str, Any]:
    """
    Execute a bounded Gemini structured function-calling session using only
    GEMINI_API_KEY from the environment and allowlisted local Ghost tools.
    Falls back cleanly to loopback mock_server when unconfigured or offline.
    """
    selected_model = _validate_model_name(
        model or os.environ.get("GEMINI_MODEL", DEFAULT_GEMINI_MODEL)
    )
    bounded_turns = max(1, min(int(max_turns), MAX_FUNCTION_TURNS))
    api_key = os.environ.get("GEMINI_API_KEY", "").strip()

    if not api_key:
        append_bridge_audit(
            {
                "event": "gemini_skipped_no_api_key",
                "model": selected_model,
            },
            audit_log_path,
        )
        fallback_outcome = None
        if fallback_url:
            fallback_outcome = dispatch_with_failover(
                payload={
                    "source": "autonomous_bridge",
                    "mode": "gemini_unconfigured_fallback",
                    "prompt_preview": sanitize_text(prompt)[:200],
                },
                primary_url=None,
                fallback_url=fallback_url,
                max_retries=1,
                timeout=min(timeout, 3.0),
                audit_log_path=audit_log_path,
                sleep_fn=sleep_fn,
            )
        outcome = {
            "ok": False,
            "mode": "fallback_no_api_key",
            "model": selected_model,
            "error": "GEMINI_API_KEY_not_set",
            "tool_calls": [],
            "fallback": fallback_outcome,
        }
        _record_bridge_state({"mode": outcome["mode"], "ok": False}, state_path)
        return outcome

    contents: List[Dict[str, Any]] = [
        {"role": "user", "parts": [{"text": sanitize_text(prompt, extra_secrets=[api_key])}]}
    ]
    executed_tools: List[Dict[str, Any]] = []

    try:
        for turn in range(1, bounded_turns + 1):
            request_body = {
                "systemInstruction": {"parts": [{"text": SYSTEM_INSTRUCTION}]},
                "contents": contents,
                "tools": [{"functionDeclarations": GEMINI_TOOL_DECLARATIONS}],
                "toolConfig": {"functionCallingConfig": {"mode": "AUTO"}},
            }
            response_json = _call_gemini_generate_content(
                model=selected_model,
                api_key=api_key,
                request_body=request_body,
                timeout=timeout,
                max_retries=max_retries,
                audit_log_path=audit_log_path,
                sleep_fn=sleep_fn,
            )
            model_content, function_calls, texts = _extract_candidate_content(response_json)
            contents.append(model_content)

            if not function_calls:
                final_text = sanitize_text("\n".join(texts), extra_secrets=[api_key])
                outcome = {
                    "ok": True,
                    "mode": "gemini_function_calling",
                    "model": selected_model,
                    "turns": turn,
                    "tool_calls": executed_tools,
                    "response_text": final_text,
                }
                append_bridge_audit(
                    {
                        "event": "gemini_session_ok",
                        "model": selected_model,
                        "turns": turn,
                        "tool_count": len(executed_tools),
                    },
                    audit_log_path,
                )
                _record_bridge_state(
                    {"mode": outcome["mode"], "ok": True, "turns": turn, "tool_count": len(executed_tools)},
                    state_path,
                )
                return outcome

            response_parts: List[Dict[str, Any]] = []
            for call in function_calls:
                tool_name = str(call.get("name", ""))
                tool_args = call.get("args")
                tool_result = execute_allowed_tool(
                    tool_name=tool_name,
                    raw_args=tool_args,
                    db_path=db_path,
                    log_dir=log_dir,
                    base_dir=base_dir,
                )
                executed_tools.append(
                    {
                        "turn": turn,
                        "name": sanitize_text(tool_name, extra_secrets=[api_key]),
                        "ok": bool(tool_result.get("ok")),
                        "error": tool_result.get("error"),
                    }
                )
                append_bridge_audit(
                    {
                        "event": "gemini_tool_exec",
                        "turn": turn,
                        "tool": tool_name,
                        "ok": bool(tool_result.get("ok")),
                        "error": tool_result.get("error"),
                    },
                    audit_log_path,
                )
                response_parts.append(
                    {
                        "functionResponse": {
                            "name": tool_name,
                            "response": tool_result,
                        }
                    }
                )

            contents.append({"role": "user", "parts": response_parts})

        outcome = {
            "ok": False,
            "mode": "gemini_max_turns_reached",
            "model": selected_model,
            "turns": bounded_turns,
            "tool_calls": executed_tools,
            "error": "max_turns_exceeded",
        }
        append_bridge_audit(
            {
                "event": "gemini_max_turns_reached",
                "model": selected_model,
                "turns": bounded_turns,
                "tool_count": len(executed_tools),
            },
            audit_log_path,
        )
        _record_bridge_state({"mode": outcome["mode"], "ok": False}, state_path)
        return outcome

    except Exception as exc:
        safe_error = sanitize_text(str(exc), extra_secrets=[api_key])
        append_bridge_audit(
            {
                "event": "gemini_session_failed",
                "model": selected_model,
                "error": safe_error,
            },
            audit_log_path,
        )
        fallback_outcome = None
        if fallback_url:
            fallback_outcome = dispatch_with_failover(
                payload={
                    "source": "autonomous_bridge",
                    "mode": "gemini_error_fallback",
                    "error": safe_error,
                    "tool_calls_completed": len(executed_tools),
                },
                primary_url=None,
                fallback_url=fallback_url,
                max_retries=1,
                timeout=min(timeout, 3.0),
                audit_log_path=audit_log_path,
                sleep_fn=sleep_fn,
            )
        outcome = {
            "ok": False,
            "mode": "fallback_gemini_error",
            "model": selected_model,
            "error": safe_error,
            "tool_calls": executed_tools,
            "fallback": fallback_outcome,
        }
        _record_bridge_state({"mode": outcome["mode"], "ok": False, "error": safe_error}, state_path)
        return outcome


def get_ollama_tool_declarations() -> List[Dict[str, Any]]:
    """Convert Ghost's allowlisted Gemini declarations into Ollama/OpenAI tool schema."""
    converted: List[Dict[str, Any]] = []
    for decl in GEMINI_TOOL_DECLARATIONS:
        raw_params = decl.get("parameters") or {}
        raw_props = raw_params.get("properties") or {}
        props: Dict[str, Any] = {}
        for prop_name, prop_spec in raw_props.items():
            props[prop_name] = {
                "type": str(prop_spec.get("type", "string")).lower(),
                "description": prop_spec.get("description", ""),
            }
        converted.append(
            {
                "type": "function",
                "function": {
                    "name": decl["name"],
                    "description": decl.get("description", ""),
                    "parameters": {
                        "type": "object",
                        "properties": props,
                    },
                },
            }
        )
    return converted


def _validate_ollama_model(model: str) -> str:
    candidate = (model or DEFAULT_OLLAMA_MODEL).strip()
    if not _SAFE_OLLAMA_MODEL_RE.match(candidate) or ".." in candidate:
        raise ValueError(f"Unsafe Ollama model identifier: {candidate!r}")
    return candidate


def _validate_ollama_url(url: str, allow_remote: bool = False) -> str:
    candidate = (url or DEFAULT_OLLAMA_URL).strip()
    parsed = urllib.parse.urlparse(candidate)
    if parsed.scheme not in ("http", "https") or not parsed.hostname:
        raise ValueError(f"Invalid Ollama endpoint URL: {candidate!r}")
    if not allow_remote and not mock_server.is_loopback_host(parsed.hostname):
        raise ValueError(
            f"Refusing non-loopback Ollama host {parsed.hostname!r}; pass allow_remote=True to override."
        )
    return candidate


def run_ollama_function_calling(
    prompt: str,
    model: Optional[str] = None,
    ollama_url: str = DEFAULT_OLLAMA_URL,
    allow_remote: bool = False,
    max_turns: int = 3,
    timeout: float = 30.0,
    fallback_url: Optional[str] = DEFAULT_MOCK_URL,
    db_path: Path = agent.DB_PATH,
    log_dir: Path = agent.LOG_DIR,
    base_dir: Path = BASE_DIR,
    audit_log_path: Path = AUDIT_LOG_PATH,
    state_path: Optional[Path] = None,
    sleep_fn: Callable[[float], None] = time.sleep,
) -> Dict[str, Any]:
    """
    Execute a 100% offline/local Ollama tool-calling session using the same
    7-tool read-only/maintenance allowlist as Gemini (no cloud API key needed).
    Enforces loopback-only Ollama endpoints by default.
    """
    selected_model = _validate_ollama_model(
        model or os.environ.get("OLLAMA_MODEL", DEFAULT_OLLAMA_MODEL)
    )
    safe_url = _validate_ollama_url(ollama_url, allow_remote=allow_remote)
    bounded_turns = max(1, min(int(max_turns), MAX_FUNCTION_TURNS))

    messages: List[Dict[str, Any]] = [
        {"role": "system", "content": SYSTEM_INSTRUCTION},
        {"role": "user", "content": sanitize_text(prompt)},
    ]
    executed_tools: List[Dict[str, Any]] = []
    ollama_tools = get_ollama_tool_declarations()

    try:
        for turn in range(1, bounded_turns + 1):
            request_body = {
                "model": selected_model,
                "messages": messages,
                "tools": ollama_tools,
                "stream": False,
            }
            resp = _post_json(safe_url, request_body, timeout=timeout)
            if not (200 <= resp.status < 300):
                raise RuntimeError(f"http_{resp.status}")
            parsed = json.loads(resp.body)
            if not isinstance(parsed, dict) or not isinstance(parsed.get("message"), dict):
                raise ValueError("ollama_invalid_response")

            assistant_msg = parsed["message"]
            tool_calls = assistant_msg.get("tool_calls")
            if not isinstance(tool_calls, list):
                tool_calls = []

            messages.append(assistant_msg)

            if not tool_calls:
                final_text = sanitize_text(str(assistant_msg.get("content", "")).strip())
                outcome = {
                    "ok": True,
                    "mode": "ollama_function_calling",
                    "model": selected_model,
                    "turns": turn,
                    "tool_calls": executed_tools,
                    "response_text": final_text,
                }
                append_bridge_audit(
                    {
                        "event": "ollama_session_ok",
                        "model": selected_model,
                        "turns": turn,
                        "tool_count": len(executed_tools),
                    },
                    audit_log_path,
                )
                _record_bridge_state(
                    {"mode": outcome["mode"], "ok": True, "turns": turn, "tool_count": len(executed_tools)},
                    state_path,
                )
                return outcome

            for call in tool_calls:
                fn_obj = call.get("function") if isinstance(call, dict) else None
                if not isinstance(fn_obj, dict):
                    continue
                tool_name = str(fn_obj.get("name", ""))
                raw_args = fn_obj.get("arguments")
                if isinstance(raw_args, str):
                    try:
                        raw_args = json.loads(raw_args) if raw_args.strip() else {}
                    except json.JSONDecodeError:
                        raw_args = "__invalid_json__"

                tool_result = execute_allowed_tool(
                    tool_name=tool_name,
                    raw_args=raw_args,
                    db_path=db_path,
                    log_dir=log_dir,
                    base_dir=base_dir,
                )
                executed_tools.append(
                    {
                        "turn": turn,
                        "name": sanitize_text(tool_name),
                        "ok": bool(tool_result.get("ok")),
                        "error": tool_result.get("error"),
                    }
                )
                append_bridge_audit(
                    {
                        "event": "ollama_tool_exec",
                        "turn": turn,
                        "tool": tool_name,
                        "ok": bool(tool_result.get("ok")),
                        "error": tool_result.get("error"),
                    },
                    audit_log_path,
                )
                messages.append(
                    {
                        "role": "tool",
                        "content": json.dumps(tool_result, sort_keys=True, separators=(",", ":")),
                    }
                )

        outcome = {
            "ok": False,
            "mode": "ollama_max_turns_reached",
            "model": selected_model,
            "turns": bounded_turns,
            "tool_calls": executed_tools,
            "error": "max_turns_exceeded",
        }
        append_bridge_audit(
            {
                "event": "ollama_max_turns_reached",
                "model": selected_model,
                "turns": bounded_turns,
                "tool_count": len(executed_tools),
            },
            audit_log_path,
        )
        _record_bridge_state({"mode": outcome["mode"], "ok": False}, state_path)
        return outcome

    except Exception as exc:
        safe_error = sanitize_text(str(exc))
        append_bridge_audit(
            {
                "event": "ollama_session_failed",
                "model": selected_model,
                "error": safe_error,
            },
            audit_log_path,
        )
        fallback_outcome = None
        if fallback_url:
            fallback_outcome = dispatch_with_failover(
                payload={
                    "source": "autonomous_bridge",
                    "mode": "ollama_error_fallback",
                    "error": safe_error,
                    "tool_calls_completed": len(executed_tools),
                },
                primary_url=None,
                fallback_url=fallback_url,
                max_retries=1,
                timeout=min(timeout, 3.0),
                audit_log_path=audit_log_path,
                sleep_fn=sleep_fn,
            )
        outcome = {
            "ok": False,
            "mode": "fallback_ollama_error",
            "model": selected_model,
            "error": safe_error,
            "tool_calls": executed_tools,
            "fallback": fallback_outcome,
        }
        _record_bridge_state({"mode": outcome["mode"], "ok": False, "error": safe_error}, state_path)
        return outcome


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Ghost Agent Autonomous Bridge")
    parser.add_argument(
        "--message",
        default="heartbeat",
        help="Payload message to dispatch through the bridge",
    )
    parser.add_argument(
        "--prompt",
        default="",
        help="Run a structured function-calling turn using Gemini or local Ollama",
    )
    parser.add_argument(
        "--provider",
        choices=("gemini", "ollama"),
        default=os.environ.get("GHOST_AI_PROVIDER", "gemini"),
        help="AI provider for --prompt: gemini (default) or local offline ollama",
    )
    parser.add_argument(
        "--model",
        default="",
        help=f"Model name (defaults: {DEFAULT_GEMINI_MODEL} for gemini, {DEFAULT_OLLAMA_MODEL} for ollama)",
    )
    parser.add_argument(
        "--ollama-url",
        default=os.environ.get("GHOST_OLLAMA_URL", DEFAULT_OLLAMA_URL),
        help=f"Local Ollama chat endpoint (default: {DEFAULT_OLLAMA_URL})",
    )
    parser.add_argument(
        "--allow-remote-ollama",
        action="store_true",
        help="Explicitly allow a non-loopback Ollama endpoint URL",
    )
    parser.add_argument(
        "--max-turns",
        type=int,
        default=3,
        help="Max structured function-calling turns (1-5)",
    )
    parser.add_argument(
        "--db",
        type=Path,
        default=agent.DB_PATH,
        help="Path to SQLite database file used by local tools",
    )
    parser.add_argument(
        "--primary-url",
        default=os.environ.get("GHOST_PRIMARY_URL", ""),
        help="Optional primary endpoint URL",
    )
    parser.add_argument(
        "--fallback-url",
        default=os.environ.get("GHOST_MOCK_URL", DEFAULT_MOCK_URL),
        help="Offline mock server URL (default: http://127.0.0.1:8787/v1/bridge)",
    )
    parser.add_argument(
        "--max-retries",
        type=int,
        default=2,
        help="Retry attempts per target before failover",
    )
    args = parser.parse_args(argv)

    if args.prompt:
        if args.provider == "ollama":
            outcome = run_ollama_function_calling(
                prompt=args.prompt,
                model=args.model or None,
                ollama_url=args.ollama_url,
                allow_remote=args.allow_remote_ollama,
                max_turns=args.max_turns,
                fallback_url=args.fallback_url or None,
                db_path=args.db,
                state_path=STATE_FILE_PATH,
            )
        else:
            outcome = run_gemini_function_calling(
                prompt=args.prompt,
                model=args.model or None,
                max_turns=args.max_turns,
                max_retries=args.max_retries,
                fallback_url=args.fallback_url or None,
                db_path=args.db,
                state_path=STATE_FILE_PATH,
            )
        print(json.dumps(outcome))
        return 0 if outcome["ok"] else 1

    outcome = dispatch_with_failover(
        payload={"message": args.message, "source": "autonomous_bridge"},
        primary_url=args.primary_url or None,
        fallback_url=args.fallback_url,
        max_retries=args.max_retries,
    )
    print(json.dumps(outcome))
    return 0 if outcome["delivered"] else 1


if __name__ == "__main__":
    sys.exit(main())
