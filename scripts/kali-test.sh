#!/usr/bin/env bash
# Single-command Kali test runner for WebSecuritySDK.
# Loads local gitignored `.env` into a subshell and runs pytest/evaluators
# cleanly without polluting your interactive shell or modifying SDK defaults.

set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
ENV_FILE="$REPO_ROOT/.env"
PYTHON_BIN="$REPO_ROOT/.venv/bin/python"
if [[ ! -x "$PYTHON_BIN" ]]; then
  PYTHON_BIN="$(command -v python3 || command -v python)"
fi

if [[ -f "$ENV_FILE" ]]; then
  set -a
  # shellcheck disable=SC1090
  source "$ENV_FILE"
  set +a
fi

usage() {
  cat <<'EOF'
Usage: ./scripts/kali-test.sh <command> [extra args...]

Commands:
  doctor      Verify .venv, .env, and installed security tool binaries
  unit        Run full offline pytest suite (M1, M2, tools, triage, tactics)
  rules       Run live Opengrep CLI tests against curated A05 rulesets
  cf          Run live Cloudflare M1->M2 integration & envelope capture
  labs-eval   Evaluate Whitebox (M1->M2) + Blackbox (Canary) on Tier 1 labs
  labs-up     Start Tier 1 labs via local Docker Compose (if Docker on Kali)
  labs-down   Stop Tier 1 labs via local Docker Compose
  all         Run doctor -> unit -> rules -> labs-eval
EOF
}

cmd="${1:-help}"
shift || true

case "$cmd" in
  doctor)
    echo "=== WebSecuritySDK Kali Environment Doctor ==="
    echo "  REPO_ROOT                  = $REPO_ROOT"
    echo "  PYTHON                     = $PYTHON_BIN"
    echo "  ENV_FILE                   = $( [[ -f "$ENV_FILE" ]] && echo "present" || echo "MISSING (run ./scripts/kali-init.sh)" )"
    echo "  WEBSEC_OPENGREP_PATH       = ${WEBSEC_OPENGREP_PATH:-<unset>}"
    echo "  WEBSEC_OPENGREP_RULESET    = ${WEBSEC_OPENGREP_RULESET:-<unset>}"
    echo "  WEBSEC_WHATWEB_PATH        = ${WEBSEC_WHATWEB_PATH:-<unset>}"
    echo "  WEBSEC_SQLMAP_PATH         = ${WEBSEC_SQLMAP_PATH:-<unset>}"
    echo "  WEBSEC_DALFOX_PATH         = ${WEBSEC_DALFOX_PATH:-<unset>}"
    echo "  WEBSEC_NUCLEI_PATH         = ${WEBSEC_NUCLEI_PATH:-<unset>}"
    echo "  WEBSEC_NUCLEI_TEMPLATES_DIR= ${WEBSEC_NUCLEI_TEMPLATES_DIR:-<unset>}"
    echo "  WEBSEC_LAB_HOST            = ${WEBSEC_LAB_HOST:-192.168.137.1}"
    if [[ -n "${WEBSEC_OPENGREP_PATH:-}" && -x "${WEBSEC_OPENGREP_PATH}" ]]; then
      echo "  opengrep version           = $("${WEBSEC_OPENGREP_PATH}" --version 2>/dev/null || echo unknown)"
    fi
    ;;

  unit)
    cd "$REPO_ROOT"
    "$PYTHON_BIN" -m pytest tests/test_pipeline.py tests/test_analysis tests/test_tools tests/test_triage tests/test_tactic_planning -v "$@"
    ;;

  rules)
    cd "$REPO_ROOT"
    RUN_OPENGREP_CLI=1 \
    WEBSEC_OPENGREP_RULESET="$REPO_ROOT/config/opengrep_rules" \
    "$PYTHON_BIN" -m pytest tests/test_analysis/test_a05_rulesets.py -v -s "$@"
    ;;

  cf)
    cd "$REPO_ROOT"
    RUN_LIVE_M1_M2=1 \
    WEBSEC_OPENGREP_RULESET="$REPO_ROOT/tests/test_analysis/rules/cloudflare-workers-injection.yml" \
    "$PYTHON_BIN" -m pytest tests/test_analysis/test_m1_m2_live.py tests/test_analysis/test_pipeline_capture.py -v -s "$@"
    ;;

  labs-eval)
    cd "$REPO_ROOT"
    WEBSEC_OPENGREP_RULESET="$REPO_ROOT/config/opengrep_rules" \
    "$PYTHON_BIN" "$REPO_ROOT/scripts/eval_a05_labs.py" "$@"
    ;;

  labs-up)
    docker compose -f "$REPO_ROOT/test-targets/a05-labs/docker-compose.yml" up -d --build "$@"
    ;;

  labs-down)
    docker compose -f "$REPO_ROOT/test-targets/a05-labs/docker-compose.yml" down "$@"
    ;;

  all)
    "$0" doctor
    "$0" unit
    "$0" rules
    "$0" labs-eval "$@"
    ;;

  *)
    usage
    exit 1
    ;;
esac
