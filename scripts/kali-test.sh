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
  benchmark   Evaluate real-world target: benchmark <juiceshop|pygoat|dvna> [args...]
  m3-sqli     Run live M3 SQLi validation regression (RUN_LIVE_M3=1)
  milestone-report  Aggregate Stage 9 & Stage 10 JSON reports into Markdown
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

  benchmark)
    target="${1:-}"
    shift || true
    case "$target" in
      juiceshop|pygoat|dvna)
        cd "$REPO_ROOT"
        WEBSEC_OPENGREP_RULESET="$REPO_ROOT/config/opengrep_rules" \
        "$PYTHON_BIN" "$REPO_ROOT/scripts/eval_${target}_a05.py" "$@"
        ;;
      *)
        echo "Usage: ./scripts/kali-test.sh benchmark <juiceshop|pygoat|dvna> [args...]" >&2
        exit 1
        ;;
    esac
    ;;

  m3-sqli)
    cd "$REPO_ROOT"
    RUN_LIVE_M3=1 "$PYTHON_BIN" -m pytest tests/test_validation/test_live_m3_sqli.py -v -s "$@"
    ;;

  m3-compare-risk)
    cd "$REPO_ROOT"
    host="${WEBSEC_LAB_HOST:-192.168.137.1}"
    pg_auth="${PYGOAT_AUTH_CONFIG:-.websec/auth/pygoat-auth.yaml}"
    dv_auth="${DVNA_AUTH_CONFIG:-.websec/auth/dvna-auth.yaml}"
    m3_args=(--host "$host" --targets juiceshop,pygoat,dvna --compare-risk)
    [ -f "$pg_auth" ] && m3_args+=(--auth-config "pygoat=$pg_auth")
    [ -f "$dv_auth" ] && m3_args+=(--auth-config "dvna=$dv_auth")
    "$PYTHON_BIN" "$REPO_ROOT/scripts/eval_m3_benchmarks.py" "${m3_args[@]}" "$@"
    "$0" milestone-report
    ;;

  cve-bench)
    cd "$REPO_ROOT"
    host="${WEBSEC_LAB_HOST:-192.168.137.1}"
    cb_args=(--host "$host" --live-nuclei)
    [ "${WEBSEC_LIVE_OSV:-0}" = "1" ] && cb_args+=(--live-osv)
    "$PYTHON_BIN" "$REPO_ROOT/scripts/eval_cve_nuclei_benchmarks.py" "${cb_args[@]}" "$@"
    "$0" milestone-report
    ;;

  milestone-report)
    cd "$REPO_ROOT"
    "$PYTHON_BIN" "$REPO_ROOT/scripts/generate_a05_milestone_report.py" "$@"
    ;;

  benchmark-all)
    cd "$REPO_ROOT"
    host="${WEBSEC_LAB_HOST:-192.168.137.1}"
    src_root="${BENCHMARK_SOURCES_DIR:-$REPO_ROOT/../benchmark-sources}"
    pg_auth="${PYGOAT_AUTH_CONFIG:-/tmp/pygoat-auth.yaml}"
    dv_auth="${DVNA_AUTH_CONFIG:-/tmp/dvna-auth.yaml}"

    "$0" benchmark juiceshop --mode both --host "$host" --source-dir "$src_root/juice-shop"
    pg_args=(--mode both --host "$host" --source-dir "$src_root/pygoat")
    [ -f "$pg_auth" ] && pg_args+=(--auth-config "$pg_auth")
    "$0" benchmark pygoat "${pg_args[@]}"

    dv_args=(--mode both --host "$host" --source-dir "$src_root/dvna")
    [ -f "$dv_auth" ] && dv_args+=(--auth-config "$dv_auth")
    "$0" benchmark dvna "${dv_args[@]}"

    m3_args=(--host "$host" --targets juiceshop,pygoat,dvna)
    [ -f "$pg_auth" ] && m3_args+=(--auth-config "pygoat=$pg_auth")
    [ -f "$dv_auth" ] && m3_args+=(--auth-config "dvna=$dv_auth")
    "$PYTHON_BIN" "$REPO_ROOT/scripts/eval_m3_benchmarks.py" "${m3_args[@]}"

    if [ -n "${TIER3_REPOS:-}" ]; then
      # shellcheck disable=SC2086
      "$PYTHON_BIN" "$REPO_ROOT/scripts/eval_tier3_clean_repos.py" --repos $TIER3_REPOS
    fi
    "$0" milestone-report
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
