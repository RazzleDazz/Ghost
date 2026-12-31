# Ghost — Hardened Edge Security Auditor & Local AI Bridge

**Ghost** is a rootless, tamper-evident security telemetry auditor and structured AI function-calling bridge engineered for **Termux on Android ARM64** (developed on Pixel 10 Pro) and standard Linux hosts.

It combines flash-friendly **SQLite WAL** storage, a **SHA-256 hash-chained audit log**, rootless `/proc/net` network inspection, static Python **AST safety scanning**, and a pure-stdlib **Gemini structured function-calling bridge** with strict tool allowlisting and loopback failover.

---

## Architecture

```mermaid
flowchart LR
    Cron["Termux Cron / run.sh (flock + log pruning)"] --> Agent["agent.py (Rootless Auditor)"]
    Agent -->|"SHA-256 Hash Chain + WAL"| DB["ghost_events.db"]
    Agent -->|"Bounded JSON Logs (max 50)"| Logs["logs/audit_*.json"]

    Bridge["autonomous_bridge.py"] -->|"x-goog-api-key header (env only)"| Gemini["Gemini API (Structured Function Calling)"]
    Gemini -->|"Allowlisted functionCall"| Bridge
    Bridge -->|"Strict Schema Validation"| Tools["Local Read-Only & Maintenance Tools"]
    Tools --> Agent
    Tools --> AST["ast_and_db_tools.py"]
    Tools --> DB

    Bridge -->|"Rotated 0600 JSONL + Redaction"| AuditLog["bridge_audit.log"]
    Bridge -->|"Offline / Error Failover"| Mock["mock_server.py (127.0.0.1:8787)"]
    CF["Cloudflare Zero Trust Access (admin.zerodayfixes.com)"] -->|"cloudflared tunnel"| Mock
```

### Exposed Gemini Tool Allowlist (`autonomous_bridge.py`)
No shell execution or arbitrary file paths are exposed to the LLM. Only seven allowlisted local tools with strict type validation can be invoked:

| Tool | Backing Module | Purpose |
|---|---|---|
| `run_security_audit` | `agent.run_audit` | Collects interfaces (with Android 15 `ip`/`ifconfig` fallback), listening sockets, storage warning, security binaries, and battery status (`dry_run=true` by default) |
| `verify_audit_chain` | `agent.verify_hash_chain` | Verifies genesis-to-head SHA-256 integrity of `ghost_events.db` |
| `collect_network_snapshot` | `agent.collect_interfaces` + `collect_sockets` | Rootless `/proc/net` (or Android 15 `ip`/`ifconfig`) interface enumeration and listening TCP/UDP sockets |
| `check_device_health` | `agent.get_battery_telemetry` + storage/binaries | Battery throttling telemetry (`termux-battery-status`), binary inventory, structured disk free-space & low-storage alert |
| `scan_codebase_ast` | `ast_and_db_tools.scan_python_ast` | Static AST check for `eval`, `exec`, `os.system`, `subprocess.Popen`, `pickle`, or `shell=True` |
| `maintain_event_db` | `ast_and_db_tools.maintain_sqlite` | WAL `TRUNCATE` checkpoint, incremental vacuum, and `PRAGMA integrity_check` |
| `check_baseline_drift` | `agent.detect_baseline_drift` | Compares the two latest recorded `security_audit` events for added/removed binaries, interfaces, or listening sockets |

---

## Quickstart

Zero external runtime dependencies (pure Python 3.12+ standard library).

### 1. Run a read-only dry-run audit
```bash
python3 agent.py --dry-run
```

### 2. Record a hash-chained audit event & verify integrity
```bash
./run.sh
python3 agent.py --verify-chain
```

### 3. Run the structured function-calling bridge (Gemini or 100% offline Ollama)
Load your Gemini key from a `chmod 600` environment file (never commit it or pass it as a CLI flag):
```bash
export GEMINI_API_KEY="your-key-from-env"
python3 autonomous_bridge.py --prompt "Run a dry-run security audit and verify the hash chain."
```
Or run **100% offline** against a local loopback Ollama daemon (`127.0.0.1:11434`, zero cloud API key required):
```bash
python3 autonomous_bridge.py --provider ollama --model llama3.2 --prompt "Check device health and verify the hash chain."
```
If the provider is unconfigured or unreachable, `autonomous_bridge.py` degrades cleanly and falls back to the local loopback receiver (`127.0.0.1:8787/v1/bridge`).

### 4. Start the loopback-only mock bridge server
```bash
python3 mock_server.py --host 127.0.0.1 --port 8787
```

### 5. Run storage hygiene & generate a sanitized audit digest
```bash
python3 maintenance.py --cleanup --dry-run
python3 maintenance.py --cleanup --digest --output ./logs/weekly_digest.md
```

### 6. Turnkey starter kit setup (Termux / Linux)
```bash
bash kit/install.sh
```
See [`kit/README.md`](kit/README.md) and [`kit/CLOUDFLARE_ZERO_TRUST_RUNBOOK.md`](kit/CLOUDFLARE_ZERO_TRUST_RUNBOOK.md) for policy templates and Zero Trust verification (`python3 zero_trust_check.py`).

### 7. Run the offline test suite & static checks
```bash
PYTHONPATH=. PYTEST_DISABLE_PLUGIN_AUTOLOAD=1 python3 -m pytest -v -p timeout --timeout=15
python3 ast_and_db_tools.py
```

---

## Sample Sanitized `--dry-run` Output

```json
{
  "dry_run": true,
  "timestamp_utc": "2026-12-24T06:00:00.000000+00:00",
  "event_type": "security_audit",
  "host_node": "android-arm64-node",
  "payload": {
    "throttled_low_battery": false,
    "battery": {
      "percentage": 84,
      "status": "DISCHARGING",
      "temperature": 29.4
    },
    "interfaces": [
      { "interface": "lo", "rx_bytes": 1048576, "tx_bytes": 1048576 },
      { "interface": "wlan0", "rx_bytes": 52428800, "tx_bytes": 12582912 }
    ],
    "listening_sockets": [
      { "proto": "tcp", "local": "127.0.0.1:8787", "remote": "0.0.0.0:0", "state": "LISTEN" }
    ],
    "binaries": {
      "nmap": "/data/data/com.termux/files/usr/bin/nmap",
      "openssl": "/data/data/com.termux/files/usr/bin/openssl",
      "ssh": "/data/data/com.termux/files/usr/bin/ssh",
      "sqlite3": "/data/data/com.termux/files/usr/bin/sqlite3",
      "python3": "/data/data/com.termux/files/usr/bin/python3",
      "curl": "/data/data/com.termux/files/usr/bin/curl"
    }
  }
}
```

Verification output:
```text
[OK] Hash chain verified across 14 event(s).
```

---

## Security & Operational Hardening Checklist

- **API Key Hygiene (`GEMINI_API_KEY`):**
  - Read strictly from the process environment (`os.environ.get("GEMINI_API_KEY")`).
  - Transmitted only via the `x-goog-api-key` HTTP request header (never in URL query parameters).
  - Redacted before writing to `bridge_audit.log`, `bridge_state.json`, error strings, or fallback payloads.
  - On Termux, store locally in `chmod 600 ~/.ghost_env` outside the repo and source it in your wrapper script.
- **Storage & Flash Hygiene (Termux / UFS):**
  - `run.sh` holds an exclusive `flock` for the duration of `agent.py` and caps `logs/audit_*.json` at 50 files.
  - `autonomous_bridge.py` rotates `bridge_audit.log` via `audit_log_guard.py` (256 KiB cap, 3 backups, `0600` mode) and bounds state history via `state_guard.py`.
  - `ast_and_db_tools.py` checkpoints SQLite WAL (`TRUNCATE`) and runs `PRAGMA incremental_vacuum(50)` + `integrity_check`.
- **Cloudflare Zero Trust Tunnel Verification (`admin.zerodayfixes.com`):**
  1. Confirm `mock_server.py` is bound strictly to `127.0.0.1:8787` (never `0.0.0.0`).
  2. Confirm `cloudflared` tunnel (`pixel-ghost-admin`) routes only to `http://127.0.0.1:8787`.
  3. Verify unauthenticated `curl -i https://admin.zerodayfixes.com/health` returns a Cloudflare Access login redirect (`302`), never direct JSON.
  4. Verify authenticated requests receive `{"ok":true,"service":"ghost_mock_bridge"}` on `/health`, `413` for payloads `> 65536` bytes, and `400` for malformed JSON.

---

## Built by Numuna Ghost Cyberworks LLC (Zero.Day)

Ghost is the open-source core behind **Zero.Day** ([zerodayfixes.com](https://zerodayfixes.com)):
- **Open-Source Core (this repo):** Rootless mobile/Linux telemetry, hash-chained SQLite auditing, AST scanning, loopback failover, and allowlisted Gemini function calling.
- **Zero.Day Commercial Builds:** Hardened edge security starter kits, custom local/hybrid AI security triage agents, and Cloudflare Zero Trust remote-admin deployments for individuals and small teams.
