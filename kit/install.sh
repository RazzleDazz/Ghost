#!/usr/bin/env bash
set -euo pipefail
umask 077

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_DIR="$(cd "${SCRIPT_DIR}/.." && pwd)"
ENV_FILE="${HOME}/.ghost_env"

echo "[Zero.Day Kit] Initializing Ghost in: ${REPO_DIR}"

if ! command -v python3 >/dev/null 2>&1; then
    echo "[ERROR] python3 is required (Python 3.10+)." >&2
    exit 1
fi

python3 -c 'import sys; assert sys.version_info >= (3, 10), f"Need Python 3.10+, got {sys.version}"'

mkdir -p "${REPO_DIR}/logs" "${REPO_DIR}/workspace"
chmod 700 "${REPO_DIR}/logs" "${REPO_DIR}/workspace"

if [[ ! -f "${ENV_FILE}" ]]; then
    cat > "${ENV_FILE}" <<'EOF'
# Ghost environment configuration (chmod 600 — never commit to git)
# export GEMINI_API_KEY="paste-your-key-here"
export GEMINI_MODEL="gemini-3.5-flash-lite"
export GHOST_MIN_FREE_GB="5.0"
EOF
    chmod 600 "${ENV_FILE}"
    echo "[OK] Created restricted env template: ${ENV_FILE} (mode 600)"
else
    chmod 600 "${ENV_FILE}"
    echo "[OK] Preserved existing env file: ${ENV_FILE} (verified mode 600)"
fi

echo "[*] Running read-only dry-run audit..."
python3 "${REPO_DIR}/agent.py" --dry-run >/dev/null
echo "[OK] agent.py --dry-run succeeded."

echo "[*] Running static AST safety scan..."
python3 -c 'import sys; sys.path.insert(0, sys.argv[1]); import ast_and_db_tools; findings = ast_and_db_tools.scan_python_ast(); assert findings == [], f"AST findings: {findings}"' "${REPO_DIR}"
echo "[OK] AST safety scan clean (0 findings)."

echo "[*] Verifying loopback binding (offline)..."
python3 "${REPO_DIR}/zero_trust_check.py" --skip-remote >/dev/null
echo "[OK] Loopback verification passed."

cat <<EOF

[READY] Suggested crontab entries (edit with: crontab -e):
  # Hourly tamper-evident security audit
  0 * * * * ${REPO_DIR}/run.sh >> ${REPO_DIR}/workspace/cron.log 2>&1

  # Weekly storage cleanup + sanitized Markdown digest (Sundays at 03:00)
  0 3 * * 0 python3 ${REPO_DIR}/maintenance.py --cleanup --digest --output ${REPO_DIR}/logs/weekly_digest.md >> ${REPO_DIR}/workspace/cron.log 2>&1

Next step:
  1. Add your GEMINI_API_KEY to ${ENV_FILE}
  2. Run: source ${ENV_FILE} && python3 ${REPO_DIR}/autonomous_bridge.py --prompt "Check device health, baseline drift, and hash chain integrity."
EOF
