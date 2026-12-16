#!/usr/bin/env bash
# One-time Kali Linux local environment initializer.
# Detects installed security binaries and writes local gitignored `.env`
# without modifying production source code or weakening fail-closed policies.

set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
ENV_FILE="$REPO_ROOT/.env"

detect_bin() {
  local name="$1"
  shift
  if command -v "$name" >/dev/null 2>&1; then
    command -v "$name"
    return 0
  fi
  for candidate in "$@"; do
    if [[ -x "$candidate" ]]; then
      echo "$candidate"
      return 0
    fi
  done
  echo ""
}

upsert_env() {
  local key="$1"
  local val="$2"
  touch "$ENV_FILE"
  if grep -qE "^${key}=" "$ENV_FILE"; then
    # Preserve existing non-empty value if caller did not force overwrite
    local current
    current="$(grep -E "^${key}=" "$ENV_FILE" | tail -n1 | cut -d= -f2-)"
    if [[ -z "$current" && -n "$val" ]]; then
      sed -i "s|^${key}=.*|${key}=${val}|" "$ENV_FILE"
    fi
  else
    echo "${key}=${val}" >> "$ENV_FILE"
  fi
}

OPENGREP_BIN="$(detect_bin opengrep "$HOME/.opengrep/cli/latest/opengrep" "/usr/local/bin/opengrep")"
WHATWEB_BIN="$(detect_bin whatweb "/usr/bin/whatweb")"
SQLMAP_BIN="$(detect_bin sqlmap "/usr/bin/sqlmap")"
DALFOX_BIN="$(detect_bin dalfox "$HOME/go/bin/dalfox" "/usr/local/bin/dalfox")"
NUCLEI_BIN="$(detect_bin nuclei "$HOME/go/bin/nuclei" "/usr/local/bin/nuclei")"

if [[ ! -f "$ENV_FILE" && -f "$REPO_ROOT/.env.example" ]]; then
  cp "$REPO_ROOT/.env.example" "$ENV_FILE"
fi

upsert_env "WEBSEC_OPENGREP_PATH" "$OPENGREP_BIN"
upsert_env "WEBSEC_OPENGREP_RULESET" "$REPO_ROOT/config/opengrep_rules"
upsert_env "WEBSEC_WHATWEB_PATH" "$WHATWEB_BIN"
upsert_env "WEBSEC_SQLMAP_PATH" "$SQLMAP_BIN"
upsert_env "WEBSEC_DALFOX_PATH" "$DALFOX_BIN"
upsert_env "WEBSEC_NUCLEI_PATH" "$NUCLEI_BIN"
upsert_env "WEBSEC_NUCLEI_TEMPLATES_DIR" "$REPO_ROOT/config/nuclei_templates"
upsert_env "WEBSEC_LAB_HOST" "192.168.137.1"

echo "[kali-init] Local .env updated at: $ENV_FILE (gitignored)"
exec "$REPO_ROOT/scripts/kali-test.sh" doctor
