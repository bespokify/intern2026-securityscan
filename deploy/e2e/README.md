# deploy/e2e — reproducible runtime for the injection vertical

A container that bundles everything the M1→M3 A05 injection vertical needs —
`opengrep`, `sqlmap`, `dalfox`, Chromium, and the SDK's Python deps — so the
whole `examples/run_lab_e2e.py` run is one `docker run`, not a day of
installing version-sensitive tools.

This is the **seed** for the "reproducible runtime" layer in
[`docs/WRAP_SDK_STRATEGY.md`](../../docs/WRAP_SDK_STRATEGY.md). It is deliberately
thin and will be replaced by a real CLI (`python -m websecuritycheck scan …`)
once the wrap lands.

## Tool versions (a contract, not a convenience)

| Tool | Version | Why pinned |
|---|---|---|
| opengrep | 2.1.0 | M2 static taint |
| dalfox | **2.13.1** | adapter targets the dalfox **v2** CLI; v3 renamed flags and breaks it |
| sqlmap | git master | M3 SQLi — TODO: pin to a release tag |
| chromium | playwright-bundled | PDF render |

Bumping dalfox to v3 without updating
`mcp_servers/websec_tools/validation/dalfox.py` will make every XSS check ERROR.

## Build

```bash
docker build -t websec-e2e deploy/e2e
```

## Run against the A05 labs

Start the labs, then run the vertical on the same Docker network (the container
reaches the lab by its compose DNS name, so `LAB_URL` is the service name, not
`localhost`):

```bash
docker compose -f test-targets/a05-labs/docker-compose.yml up -d --build

# deterministic planner (no model, no key) — XSS confirms, SQLi stays INCONCLUSIVE
docker run --rm \
  --network a05-labs_default \
  -v "$PWD:/work" \
  -e LAB_URL=http://express-lab:4101 \
  -e REPORT=/work/reports/Week9/lab_a05_report_e2e.html \
  -e USE_LLM=0 \
  websec-e2e

# LLM planner — derives white-box SQLi hints, so SQLi confirms too.
# Needs OPENAI_API_KEY in the mounted repo's .env (gitignored).
docker run --rm \
  --network a05-labs_default \
  -v "$PWD:/work" \
  -e LAB_URL=http://express-lab:4101 \
  -e REPORT=/work/reports/Week9/lab_a05_report_e2e.html \
  -e USE_LLM=1 \
  websec-e2e
```

Output: the HTML report at `REPORT`, and a `.pdf` rendered alongside it.

## Known rough edges (tracked in the strategy)

- The target, source repo and auth are still hardcoded in `run_lab_e2e.py`;
  `launch_e2e.py` only overrides `LAB_URL`.
- The deterministic planner is imported from `tests/` and cannot derive SQLi
  white-box hints — that is the `USE_LLM=1` vs `=0` difference.
- `sqlmap` is unpinned. Pin it before this is anything but a lab tool.
