# Zero.Day Edge Security Starter Kit (`kit/`)

Turnkey deployment scaffolding for running **Ghost** on **Termux (Android ARM64)**, **Raspberry Pi**, or **Debian/Ubuntu Linux** with strict secret hygiene, bounded flash/disk storage, and Cloudflare Zero Trust remote administration.

## Contents
- `install.sh` — Idempotent setup script (`umask 077`, creates `chmod 600 ~/.ghost_env` template without overwriting secrets, validates Python, runs dry-run & AST checks, prints recommended cron entries).
- `policy.example.json` — Baseline configuration template for storage thresholds, log retention, loopback bindings, and expected binaries.
- `CLOUDFLARE_ZERO_TRUST_RUNBOOK.md` — Step-by-step guide to expose `127.0.0.1:8787` only through Cloudflare Tunnel + Cloudflare Access edge authentication and verify with `zero_trust_check.py`.

## Quickstart
```bash
bash kit/install.sh
```

### Weekly Maintenance & Digest
```bash
# Preview storage cleanup without deleting files
python3 maintenance.py --cleanup --dry-run

# Run cleanup + WAL compaction and write a sanitized Markdown digest
python3 maintenance.py --cleanup --digest --output ./logs/weekly_digest.md
```
