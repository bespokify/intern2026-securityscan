# WebSecuritySDK (`v0.4.0`)

Proof-verified web security auditing and active OWASP A05 injection testing — shipped as a self-contained Docker CLI (`ghcr.io/bespokify/websec-injection:v0.4.0`) and a typed Python SDK.

- **Zero false positives by design:** the LLM plans bounded test cases, never verdicts. Every `CONFIRMED` finding is backed by reproducible live proof inside your authorized scope.
- **Four CLI modes:** `audit` (fast deterministic posture, npm/PyPI dependency CVEs via OSV, opt-in allowlisted Nuclei checks & CI gate), `scan` (4-hop AST taint + active A05 verification across 7 categories), `full` (`audit` + `scan` in one pass with `full-summary.json`), and `doctor` (environment preflight).
- **Next-gen LLM & Auth support:** native compatibility and cost metering for `openai:gpt-6.1-terra`, `gpt-5.4`, `gpt-5.2`, `gpt-5-mini`, `gpt-4o`, and Bedrock models (plus `$0.00` `--deterministic` mode), stateless category-scoped Strands agents, and automatic Django/Angular/Laravel CSRF companion headers (`X-CSRFToken` / `X-XSRF-TOKEN`).
- **Offline self-contained reports:** interactive HTML protected by strict `script-src 'sha256-...'` CSP, headless Chromium PDF (`java_script_enabled=False`), SARIF 2.1.0, and redacted JSON with real `llm_usage` token, prompt-cache & USD cost metering.

---

## Quickstart (Docker)

The container bundles `opengrep`, `sqlmap`, `dalfox`, `nuclei`, and headless Chromium — nothing to install except Docker.

```bash
# 1. Pull image & verify environment
docker pull ghcr.io/bespokify/websec-injection:v0.4.0
docker run --rm ghcr.io/bespokify/websec-injection:v0.4.0 doctor --strict

# 2. Fast deterministic posture & dependency CVE audit ($0.00, no API key)
docker run --rm \
  --add-host=host.docker.internal:host-gateway \
  -v "/path/to/repo:/src:ro" \
  -v "$(pwd)/out:/out" \
  ghcr.io/bespokify/websec-injection:v0.4.0 audit \
    --target http://host.docker.internal:4101 \
    --source /src \
    --scope http://host.docker.internal:4101 \
    --live-osv --with-nuclei \
    --output-dir /out/audit

# 3. Full assessment (audit + active A05 scan) with GPT-6.1 Terra
docker run --rm \
  --add-host=host.docker.internal:host-gateway \
  -v "/path/to/repo:/src:ro" \
  -v "$(pwd)/out:/out" \
  -e OPENAI_API_KEY \
  ghcr.io/bespokify/websec-injection:v0.4.0 full \
    --target http://host.docker.internal:4101 \
    --source /src \
    --scope http://host.docker.internal:4101 \
    --model openai:gpt-6.1-terra \
    --live-osv --with-nuclei \
    --output-dir /out/full --no-pdf
```

### Automatic Authenticated Scans, Auto-CSRF & `$0.00` Deterministic Mode

- **Zero-token local iteration:** add `--deterministic` to `scan` or `full` to run the entire M1 → M2 → M3 pipeline with **0 LLM calls (`$0.00`)** and no `OPENAI_API_KEY`.
- **Recommended LLM model:** `--model openai:gpt-6.1-terra` (~50% lower cost than `gpt-4o` with automatic prompt caching and full schema adherence). Also supports `gpt-5.4`, `gpt-5.2`, `gpt-5-mini`, `gpt-4o`, and Bedrock models.
- **Automatic login & CSRF sync (`--login-url`):** supports `json_api` (JWT/bearer tokens & cookies), `html_form` (hidden CSRF extraction & session verification), and Playwright `storage_state`. Automatically derives `X-CSRFToken` (from rotated `csrftoken` cookies) and URL-decoded `X-XSRF-TOKEN` (from `XSRF-TOKEN` cookies) across recon, baselines, `sqlmap`, `dalfox`, and `SAFE_HTTP_VERIFY`. Pass passwords via `-e WEBSEC_AUTH_PASS` to keep them out of shell history:

```bash
docker run --rm \
  --add-host=host.docker.internal:host-gateway \
  -v "/path/to/repo:/src:ro" \
  -v "$(pwd)/out:/out" \
  -e OPENAI_API_KEY \
  -e WEBSEC_AUTH_PASS \
  ghcr.io/bespokify/websec-injection:v0.4.0 full \
    --target http://host.docker.internal:8000 \
    --source /src \
    --scope http://host.docker.internal:8000 \
    --login-url http://host.docker.internal:8000/login/ \
    --auth-user "user@example.com" \
    --auth-user-field username \
    --auth-mode html_form \
    --model openai:gpt-6.1-terra \
    --output-dir /out/full-auth --no-pdf
```

> **Note:** `--scope` must include the URL scheme (`http://` or `https://`). For Django or HTML forms where the username contains `@`, pass `--auth-user-field username`. Full CLI flag reference: [docs/site/docs.html](docs/site/docs.html) and [deploy/e2e/README.md](deploy/e2e/README.md).

---

## Measured Benchmarks & Real LLM Cost (`v0.4.0`)

Measured end-to-end in `full` mode (`audit` + active `scan`) capturing real API token counts (including prompt caching and reasoning tokens) under `llm_usage` in `scan-report.json` and `full-summary.json`.

| Target | `audit` (`$0.00`) | `M2` Dedupe | **`scan` Confirmed (0 FP)** | Model | Calls | Tokens (`in` / `out`) | **Measured Cost** |
|---|---|---|---|---|---|---|---|
| **DVNA** (`sqlite`) | `WARN` (`10`, `1` CVE) | `9 → 6` | **4** (`SQLi`, `XSS`, `Code`, `CMDi` · 7 proofs) | `gpt-6.1-terra` | `5` | `12,832` (`8,803` / `4,029`) | **`$0.0245`** |
| **OWASP PyGoat** (`v2.0.1`) | `BLOCK` (`31`, `1` CVE) | `11 → 9` | **4** (`XSS /xssL2`, `Code ×2`, `CMDi`) | `gpt-6.1-terra` | `4` | `9,538` (`6,691` / `2,847`) | **`$0.0159`** |
| **OWASP Juice Shop** (`v17.1.1`) | `BLOCK` (`41`, `1` CVE) | `22 → 15` | **1** (`SQLi /rest/products/search` · 2 proofs) | `gpt-6.1-terra` | `15` | `37,752` (`26,292` / `11,460`) | **`$0.0587`** |
| **Express Lab** (baseline) | `WARN` (`4`) | `10 → 10` | **5** (`SQLi`, `XSS`, `Code`, `SSTI`, `CMDi`) | `gpt-4o` | `7` | `15,608` (`12,379` / `3,229`) | **`$0.0632`** |
| **Total (4 apps)** | **86 findings (`3` CVEs)** | **-12 duplicates** | **14 confirmed · 0 FP** | — | **31** | **75,730** | **`$0.1623`** *(3 OWASP/Node: **`$0.0991`**)* |

- **~50% cheaper than `gpt-4o`:** across the 3 OWASP/Node apps (DVNA, PyGoat, Juice Shop), `openai:gpt-6.1-terra` (`$1.00`/`$5.00` per 1M tokens, `$0.05` cached) cost **`$0.0991`** total (~`$0.033`/app) vs `$0.1974` on `gpt-4o`, with **0 retries** and **0 `not_validated`** items.
- **PyGoat reproducibility note:** the upstream Docker Hub image `pygoat/pygoat:v2.0.1` lags behind the GitHub `v2.0.1` tag (omitting `/cmd_lab2`, `/mitre/25/lab/api`, `/xssL2`, `/xssL3`); the benchmark above runs PyGoat built directly from the GitHub `v2.0.1` source.
- **Deterministic mode (`--deterministic`)** and **`audit`** both cost **`$0.00`** (0 LLM tokens).

---

## Architecture (M1 → M2 → M3 → Reports)

| Stage | Responsibility | Key Modules |
|---|---|---|
| **M1 Recon & Auth** | Multi-source endpoint discovery (OpenAPI, HTML spider, JS bundles, GraphQL, source routes) + authenticated session bootstrap with auto `X-CSRFToken` / `X-XSRF-TOKEN` companion headers | `pipeline.py`, `recon/`, `mcp_servers/websec_tools/recon/` |
| **M2 Analysis** | Opengrep A05 rules + bounded 4-hop inter-procedural & cross-file AST taint (`RepoAstCache`, cycle guards, Python & JS/TS), route-to-sink binding, and hypothesis deduplication before M3 | `analysis/`, `hypothesis/`, `vertical/injection.py` |
| **M3 Validation** | Stateless category-scoped Strands tactic planning with `ValidationError` retry recovery, 7 active validators (`sqlmap`, `dalfox`, `safe-http-verify`, headless Playwright), deterministic proof verification & LLM cost metering | `tactic_planning/`, `validation/` |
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
scanner = InjectionScanner(model="openai:gpt-6.1-terra", scope=["http://localhost:4101"])
report = scanner.scan(target="http://localhost:4101", source="./app")
print(report.status, len(report.confirmed), report.llm_usage.to_dict())
```

---

## Safety Guarantees

- **Mandatory Scope Guard:** every outbound HTTP request, login call, and tool execution is checked against `authorized_scope` before sending. **Only scan targets you own or have written authorization to test.**
- **Centralized Redaction:** credentials, tokens, cookies, CSRF headers (`X-CSRFToken`, `X-XSRF-TOKEN`), PEM blocks, and sensitive query parameters are redacted from stdout, JSON, SARIF, HTML, and PDF exports.
- **Hardened Output:** self-contained HTML uses strict SHA-256 CSP with zero external CDNs or DOM-XSS sinks; PDF rendering runs Chromium with JavaScript disabled; file writes are atomic and symlink-safe.

---

## Local Development

```bash
# Run test suite (offline, no network, no API key required)
pytest --ignore=tests/test_engine.py

# Lint
ruff check src mcp_servers tests

# Build local Docker image
docker build -f deploy/e2e/Dockerfile -t ghcr.io/bespokify/websec-injection:v0.4.0 .
```

Interactive landing page, visual open-source internals breakdown, CLI docs, and live demo reports live in [docs/site/index.html](docs/site/index.html), [docs/site/architecture.html](docs/site/architecture.html), and [docs/site/docs.html](docs/site/docs.html).
