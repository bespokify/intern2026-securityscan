# WebSecuritySDK (`v0.3.0`)

Proof-verified web security auditing and active OWASP A05 injection testing — shipped as a self-contained Docker CLI (`ghcr.io/bespokify/websec-injection:v0.3.0`) and a typed Python SDK.

- **Zero false positives by design:** the LLM plans bounded test cases, never verdicts. Every `CONFIRMED` finding is backed by reproducible live proof inside your authorized scope.
- **Four CLI modes:** `audit` (fast deterministic posture, dependency CVEs & CI gate), `scan` (white-box + active A05 verification across 7 categories), `full` (`audit` + `scan` in one pass with `full-summary.json`), and `doctor` (environment preflight).
- **Offline self-contained reports:** interactive HTML protected by strict `script-src 'sha256-...'` CSP, headless Chromium PDF (`java_script_enabled=False`), SARIF 2.1.0, and redacted JSON with real `llm_usage` token & USD cost metering.

---

## Quickstart (Docker)

The container bundles `opengrep`, `sqlmap`, `dalfox`, `nuclei`, and headless Chromium — nothing to install except Docker.

```bash
# 1. Pull image & verify environment
docker pull ghcr.io/bespokify/websec-injection:v0.3.0
docker run --rm ghcr.io/bespokify/websec-injection:v0.3.0 doctor --strict

# 2. Fast deterministic posture audit ($0.00, no API key)
docker run --rm \
  --add-host=host.docker.internal:host-gateway \
  -v "/path/to/repo:/src:ro" \
  -v "$(pwd)/out:/out" \
  ghcr.io/bespokify/websec-injection:v0.3.0 audit \
    --target http://host.docker.internal:4101 \
    --source /src \
    --scope http://host.docker.internal:4101 \
    --output-dir /out/audit

# 3. Full assessment (audit + active A05 scan) with LLM planning
docker run --rm \
  --add-host=host.docker.internal:host-gateway \
  -v "/path/to/repo:/src:ro" \
  -v "$(pwd)/out:/out" \
  -e OPENAI_API_KEY \
  ghcr.io/bespokify/websec-injection:v0.3.0 full \
    --target http://host.docker.internal:4101 \
    --source /src \
    --scope http://host.docker.internal:4101 \
    --model openai:gpt-4o \
    --output-dir /out/full --no-pdf
```

### Automatic Authenticated Scans & `$0.00` Deterministic Mode

- **Zero-token local iteration:** add `--deterministic` to `scan` or `full` to run the entire M1 → M2 → M3 pipeline with **0 LLM calls (`$0.00`)** and no `OPENAI_API_KEY`.
- **Lower LLM cost:** pass `--model openai:gpt-4o-mini` (~16× cheaper than `gpt-4o`).
- **Automatic login (`--login-url`):** supports JSON API (auto-detecting common token paths & cookies) and HTML form login (with automatic CSRF extraction). Pass passwords via `-e WEBSEC_AUTH_PASS` to keep them out of shell history:

```bash
docker run --rm \
  --add-host=host.docker.internal:host-gateway \
  -v "/path/to/repo:/src:ro" \
  -v "$(pwd)/out:/out" \
  -e OPENAI_API_KEY \
  -e WEBSEC_AUTH_PASS \
  ghcr.io/bespokify/websec-injection:v0.3.0 full \
    --target http://host.docker.internal:8000 \
    --source /src \
    --scope http://host.docker.internal:8000 \
    --login-url http://host.docker.internal:8000/login/ \
    --auth-user "user@example.com" \
    --auth-user-field username \
    --auth-mode html_form \
    --output-dir /out/full-auth --no-pdf
```

> **Note:** `--scope` must include the URL scheme (`http://` or `https://`). For Django or HTML forms where the username contains `@`, pass `--auth-user-field username`. Full CLI flag reference: [docs/site/docs.html](docs/site/docs.html) and [deploy/e2e/README.md](deploy/e2e/README.md).

---

## Measured Benchmarks & Real LLM Cost (`v0.3.0`)

Measured end-to-end in `full` mode (`audit` + active `scan`) using `openai:gpt-4o` (`$2.50` / `$10.00` per 1M input/output tokens). Token counts are captured directly from OpenAI API responses and recorded under `llm_usage` in `scan-report.json` and `full-summary.json`.

| Target | `audit` (`$0.00`) | `M2` Dedupe | **`scan` Confirmed (0 FP)** | LLM Calls | Tokens (`in` / `out`) | **`gpt-4o` Cost** | `gpt-4o-mini` Est. |
|---|---|---|---|---|---|---|---|
| **Express Lab** | `WARN` (`4`) | `10 → 10` | **5** (`SQLi`, `XSS`, `Code`, `SSTI`, `CMDi`) | `7` | `15,608` (`12,379` / `3,229`) | **`$0.0632`** | `~$0.0038` |
| **DVNA** (`sqlite`) | `WARN` (`9`) | `9 → 6` | **3** (`SQLi`, `XSS`, `Code`)* | `5` | `10,957` (`8,695` / `2,262`) | **`$0.0444`** | `~$0.0027` |
| **OWASP PyGoat** (`v2.0.1`) | `BLOCK` (`30`) | `11 → 9` | **3** (`Code ×2`, `CMDi`) | `4` | `7,871` (`6,289` / `1,582`) | **`$0.0315`** | `~$0.0019` |
| **OWASP Juice Shop** (`v17.1.1`) | `BLOCK` (`38`) | `22 → 15` | **1** (`SQLi /rest/products/search`) | `15` | `31,501` (`25,803` / `5,698`) | **`$0.1215`** | `~$0.0073` |
| **Total (4 apps)** | **81 findings** | **-12 duplicates** | **12 confirmed · 0 FP** | **31** | **65,937** (`53,166` / `12,771`) | **`$0.2606`** (~`$0.065`/app) | **`~$0.0156`** (~`$0.004`/app) |

- \*On **DVNA**, OS Command Injection (`POST /app/ping`) was additionally confirmed in `--deterministic` (`$0.00`) mode.
- **PyGoat reproducibility note:** the upstream Docker Hub image `pygoat/pygoat:v2.0.1` lags behind the GitHub `v2.0.1` tag (omitting `/cmd_lab2`, `/mitre/25/lab/api`, `/xssL2`, `/xssL3`); the benchmark above runs PyGoat built directly from the GitHub `v2.0.1` source.
- **Deterministic mode (`--deterministic`)** and **`audit`** both cost **`$0.00`** (0 LLM tokens).

---

## Architecture (M1 → M2 → M3 → Reports)

| Stage | Responsibility | Key Modules |
|---|---|---|
| **M1 Recon** | Multi-source endpoint discovery (OpenAPI, HTML spider, JS bundles, GraphQL, source routes) + authenticated session bootstrap | `pipeline.py`, `recon/`, `mcp_servers/websec_tools/recon/` |
| **M2 Analysis** | Opengrep A05 taint analysis, route-to-sink binding, OSV CVE manifest matching, and hypothesis deduplication before M3 | `analysis/`, `hypothesis/`, `vertical/injection.py` |
| **M3 Validation** | Bounded LOW-risk tactic planning (`sqlmap`, `dalfox`, `safe-http-verify`, headless Playwright browser) with deterministic proof verification & LLM cost metering | `tactic_planning/`, `validation/` |
| **Posture & CVE Audit** | Deterministic secrets scanning, auth-guard anomaly detection, static/dynamic misconfig checks, offline/live OSV dependency CVE audit (`--live-osv`), and opt-in SHA-256-allowlisted Nuclei checks (`--with-nuclei`) | `predeploy.py`, `analysis/cve/`, `checks/` |
| **Reports** | Self-contained CSP-protected HTML, JS-disabled PDF, SARIF 2.1.0, redacted JSON, and unified `full-summary.json` | `results/` |

---

## Python SDK

```bash
pip install -e ".[dev]"
pip install -e ".[openai,browser]"  # optional LLM & Playwright PDF/DOM extras
```

```python
from websecuritycheck import InjectionScanner, SecurityChecker

# Passive posture checks (headers, cookies, tls, cors)
checker = SecurityChecker(model="openai:gpt-4o", scope=["https://myapp.com"])
posture = checker.check_headers(target="https://myapp.com")

# Active white-box A05 injection scan (set deterministic=True for $0.00 / no API key)
scanner = InjectionScanner(model="openai:gpt-4o", scope=["http://localhost:4101"])
report = scanner.scan(target="http://localhost:4101", source="./app")
print(report.status, len(report.confirmed), report.llm_usage.to_dict())
```

---

## Safety Guarantees

- **Mandatory Scope Guard:** every outbound HTTP request, login call, and tool execution is checked against `authorized_scope` before sending. **Only scan targets you own or have written authorization to test.**
- **Centralized Redaction:** credentials, tokens, cookies, PEM blocks, and sensitive query parameters are redacted from stdout, JSON, SARIF, HTML, and PDF exports.
- **Hardened Output:** self-contained HTML uses strict SHA-256 CSP with zero external CDNs or DOM-XSS sinks; PDF rendering runs Chromium with JavaScript disabled; file writes are atomic and symlink-safe.

---

## Local Development

```bash
# Run test suite (offline, no network, no API key required)
pytest --ignore=tests/test_engine.py

# Lint
ruff check src mcp_servers tests

# Build local Docker image
docker build -f deploy/e2e/Dockerfile -t ghcr.io/bespokify/websec-injection:v0.3.0 .
```

Interactive landing page, open-source internals breakdown, CLI docs, and live demo reports live in [docs/site/index.html](docs/site/index.html), [docs/site/architecture.html](docs/site/architecture.html), and [docs/site/docs.html](docs/site/docs.html).
