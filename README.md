# WebSecurityCheck SDK

A typed SDK for agentic web-security checks, built on Strands Agents.

Install one package, call one typed method on a target you own, get back a
structured result — findings, errors, trace. You never write a prompt and
never import `strands`.

It reports what a target does; it does not advise how to change it. A
finding is backed by a tool result from this run, and nothing the SDK sees
tells it what a fix would break.

```python
from websecuritycheck import SecurityChecker

checker = SecurityChecker(model="gemini:gemini-3.8-flash", scope=["https://myapp.com"])
result = checker.check_headers(target="https://myapp.com")

result.status     # passed | issues_found | partial | failed
result.findings   # problems in the target
result.errors     # failures of the SDK, a tool, or the model
result.trace      # every step the agent took
```

> **Status: Passive checks (`headers`, `cookies`, `tls`, `cors`), M1 Recon, M2 Static/CVE Analysis, Blackbox Canary Triage, AI Hypothesis/Tactic Planning, M3 `ValidationPlanExecutor` (`CapabilityRegistry`), and Pre-Deploy Report export (JSON/SARIF/HTML) are implemented.**
>
> | Working | |
> |---|---|
> | Passive web config checks (`headers`, `cookies`, `tls`, `cors`, `surface`) | `checker.py`, `checks/`, `engine/` |
> | Multi-source M1 Recon + Auth bootstrap (`bootstrap_recon_auth`) | `pipeline.py`, `recon/`, `mcp_servers/websec_tools/recon/` |
> | M2 Static & CVE Analysis (Opengrep A05, Route Binding, AST Taint, OSV CVE) | `analysis/` |
> | Blackbox Canary Triage (SQLi, XSS, SSTI, CRLF, NoSQLi) + Canary → Hypothesis | `triage/`, `hypothesis/generate.py` |
> | M3 `ValidationPlanExecutor` + `CapabilityRegistry` + `SingleStepRefinementFeedback` | `validation/` |
> | Centralized redaction, Scope guard, Injection guard | `policy/redaction.py`, `policy/scope_guard.py`, `policy/injection_guard.py` |
> | Unified Pre-Deploy Report (JSON, SARIF 2.1.0, HTML, exit codes) | `predeploy.py`, `results/predeploy.py` |
>
> [docs/HOW_IT_WORKS.md](docs/HOW_IT_WORKS.md) walks through a check in plain
> language. `pytest` is 235 tests, no network and no model.

---

## Checks in v0.1

| Check | Method | Covers |
|---|---|---|
| `headers` | `check_headers` | HSTS, CSP, X-Frame-Options, X-Content-Type-Options |
| `cookies` | `check_cookies` | Secure, HttpOnly, SameSite |
| `tls` | `check_tls` | protocol version, chain validity, expiry |
| `cors` | `check_cors` | allow-origin, allow-credentials |

`check_all(target)` runs all four.

---

## Install

```bash
pip install -e ".[dev]"
pip install -e ".[openai,browser]"  # only when those integrations are needed
cp .env.example .env     # only needed for a full agent run, later
```

The examples import the package, so the editable install is the one setup
step. Without it they fail with `ModuleNotFoundError: websecuritycheck`.

## Run

```bash
# probe a site through a real MCP subprocess — no model needed
python examples/probe_target.py https://example.com
python examples/probe_target.py https://example.com --scope https://other.test  # watch it block
python examples/probe_target.py https://example.com --json report.json

# watch the policy hooks decide, on hand-built events — no network either
python examples/inspect_hooks.py

# tests: no network, no model
pytest
```

## Module 2 source analysis

The MCP server exposes `inspect_source_tree`, `read_source_file`,
`search_source`, and `analyze_source`. The first three are bounded,
repository-confined source tools. `analyze_source` invokes an externally
installed Opengrep binary using trusted server-side configuration:

```bash
export WEBSEC_OPENGREP_PATH=opengrep
export WEBSEC_OPENGREP_RULESET=p/default
python -m mcp_servers.websec_tools.server
```

Install Opengrep separately; the Python package does not bundle or download it.
The ruleset and executable are not caller-controlled MCP arguments, and
Opengrep output is analyzer observation rather than a vulnerability verdict.

For a direct local-fixture smoke test, use the included runner:

```bash
python examples/analyze_source.py ~/Intern/test/fixtures/vulnerable_app --tool inspect_source_tree
python examples/analyze_source.py ~/Intern/test/fixtures/vulnerable_app --tool search_source --query eval
python examples/analyze_source.py ~/Intern/test/fixtures/vulnerable_app --tool analyze_source
```
`examples/run_check.py` — one full agent run — is not written yet.

---

## Scope is required

```python
SecurityChecker(model="...", scope=["https://myapp.com"])   # ok
SecurityChecker(model="...")                                # ValueError
```

There is no default and no "scan anything" mode. A tool call to a target
outside the scope is cancelled before it runs, and the block is reported in
`result.errors`.

**Only scan a target you own or have written permission to test.** Every probe
in this SDK is passive and read-only, but passive is not the same as
authorised.

---

## Documentation

| | |
|---|---|
| [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) | the layers, the turn diagram, the frozen contracts, the open questions |
| [docs/GIT_FLOW.md](docs/GIT_FLOW.md) | branches, commits, reviews, releases |
| [docs/HOW_IT_WORKS.md](docs/HOW_IT_WORKS.md) | what a check does, in plain language |
