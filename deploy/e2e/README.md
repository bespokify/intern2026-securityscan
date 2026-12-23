# deploy/e2e — self-contained runtime for the injection vertical

A container that bundles everything the WebSecuritySDK needs —
`opengrep`, `sqlmap`, `dalfox`, `nuclei`, Chromium, the SDK's Python deps **and
the SDK itself** — so `audit`, `scan`, `full`, or `doctor` is one `docker run`,
not a day of installing version-sensitive tools. The entry point is the real CLI
(`python -m websecuritycheck <command> …`), so a user mounts only **their**
source and output directory; the image carries the rest.

This is the "reproducible runtime" layer from
[`docs/WRAP_SDK_STRATEGY.md`](../../docs/WRAP_SDK_STRATEGY.md).

> **`scan` sends active traffic** (sqlmap / dalfox payloads). Only run it against
> a target you are authorized to test, and keep `--target` inside `--scope`.

## Tool versions (a contract, not a convenience)

| Tool | Version | Purpose |
|---|---|---|
| opengrep | 2.1.0 | M2 static taint |
| sqlmap | **1.10.12** | M3 SQLi detection |
| dalfox | **2.13.1** | M3 XSS detection (adapter auto-detects both v2.13+ and v3.x) |
| nuclei | **3.3.9** | M3 CVE safe-check (offline SHA-256 allowlisted templates) |
| chromium | playwright-bundled | M1 browser recon, M3 browser XSS verification, PDF render |

The container runs as non-root user `websec` (`UID 10001`). On Linux hosts, ensure
mounted output directories (e.g. `/out`) are writable by UID `10001`.

## Verify the runtime (`doctor`)

```bash
docker run --rm websec-injection doctor --strict
```

## Run security posture audit (`audit`)

Runs deterministic static + dynamic checks (secrets, auth-guard, misconfig,
optional `--with-canary` M1/A05 triage, `--auth-config`, `--baseline`) and emits
`audit-report.json`, `audit-report.sarif.json`, and interactive `audit-report.html`
(`predeploy` remains supported as a deprecated alias):

```bash
docker run --rm \
  -v "$PWD:/src:ro" \
  -v "$PWD/out:/out" \
  websec-injection audit \
    --target http://host.docker.internal:4101 \
    --source /src \
    --with-canary \
    --output-dir /out
```

Exit codes: `0` (`PASS`/`WARN`), `1` (operational/config error), `2` (`BLOCK` —
confirmed vulnerability or deploy-blocking secret/misconfig).

## Run complete assessment (`full`)

Runs `audit` (without redundant Canary probes) and active A05 `scan` together in
one pass, writing `audit-report.*`, `scan-report.*`, and redacted
`full-summary.json`:

```bash
docker run --rm \
  -v /path/to/their/repo:/src \
  -v "$PWD/out:/out" \
  -e OPENAI_API_KEY=sk-... \
  websec-injection full \
    --target http://host.docker.internal:4101 \
    --source /src \
    --categories sqli,xss,ssti \
    --output-dir /out/full
```

Exit codes: `0` (clean/non-blocking), `2` (`audit` blocked or `scan` confirmed an
A05 exploit), `1` (operational error).

### Automatic Login (`--login-url`)

Pass `--login-url` with `--auth-user` (or `WEBSEC_AUTH_USER`) and
`WEBSEC_AUTH_PASS` (or `--auth-pass`) to `audit`, `scan`, or `full`. The CLI
authenticates once inside `--scope`, auto-detects JSON tokens or HTML form CSRF
session cookies (`--auth-mode auto|json_api|html_form`), and shares the
extracted headers across stages without logging credentials:

```bash
docker run --rm \
  -v /path/to/their/repo:/src \
  -v "$PWD/out:/out" \
  -e OPENAI_API_KEY \
  -e WEBSEC_AUTH_PASS \
  websec-injection full \
    --target http://host.docker.internal:3000 \
    --source /src \
    --login-url /rest/user/login \
    --auth-user "user@example.com" \
    --output-dir /out/full-auth
```

## Build

Build context is the **repo root** (the image COPYs `src/ mcp_servers/ config/
tactics/ tests/`):

```bash
docker build -t websec-injection -f deploy/e2e/Dockerfile .
```

## Run — the way an external user would

Mount their source, mount an output dir, pass their running target and an API
key. Nothing else to install:

```bash
docker run --rm \
  -v /path/to/their/repo:/src \        # white-box source (opengrep reads locally)
  -v "$PWD/out:/out" \                 # where the report lands
  -e OPENAI_API_KEY=sk-... \           # LLM planner (needed for SQLi hints)
  websec-injection scan \
    --target https://staging.their-app.com \
    --source /src \
    --header "Authorization: Bearer <token>" \
    --categories sqli,xss \
    --report /out/report.html \
    --json /out/report.json
```

Output: `out/report.html` + `out/report.pdf` + redacted `out/report.json`. Add `--deterministic` to skip the
model (no key needed; XSS still confirms, SQLi stays INCONCLUSIVE).

> **`--source` must be inside a git repository.** Route-binding snapshots a git
> revision to tie sinks to endpoints; a bare, non-git directory yields **0
> hypotheses** (and today, silently — a loud error for this is tracked with the
> `doctor` / fail-closed milestone). Mount the repo root, then point `--source`
> at it or a subdirectory within it.

`docker run websec-injection` with no args prints `websecuritycheck --help`.

## Run against the bundled A05 labs (development)

The target must be reachable from the container. Join the lab's network and use
its compose DNS name. The lab source is a *subdirectory* of this repo, so mount
the **repo root** (a git repo) as `/src` and point `--source` at the subdir:

```bash
docker compose -f test-targets/a05-labs/docker-compose.yml up -d --build

docker run --rm \
  --network a05-labs_default \
  -v "$PWD:/src" \
  -v "$PWD/reports:/out" \
  -e OPENAI_API_KEY=sk-... \
  websec-injection scan \
    --target http://express-lab:4101 \
    --source /src/test-targets/a05-labs/express-lab \
    --header "Authorization: Bearer lab-demo-token" \
    --categories sqli,xss,code,crlf \
    --report /out/lab_a05_report.html
```

Expected (LLM planner): 3 CONFIRMED — SQLi `/products`, SQLi `/admin/audit`,
XSS `/search` — and code `/calc` + crlf `/redirect` as NOT_VALIDATED.

## Transitional notes

- The image still COPYs `tests/` because the default category wiring
  (`vertical/_wiring.py`) borrows tactic docs from `tests/_factories`. HTML/PDF
  rendering has been moved into `src/websecuritycheck/results/render_injection_html.py`
  so `examples/` is no longer copied into the image.
- `launch_e2e.py` / `launch_scan.py` are earlier launchers kept for reference;
  the CLI entry point supersedes them.
