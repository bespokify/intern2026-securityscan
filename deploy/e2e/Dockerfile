# Self-contained runtime for WebSecuritySDK (audit, scan, full, doctor):
# M1 recon -> M2 opengrep taint + static/CVE audit -> Canary triage ->
# M3 sqlmap/dalfox/nuclei/playwright -> JSON/SARIF/HTML/PDF reports.
#
# Pinned external binary versions:
#   - opengrep 2.1.0     static taint (M2)
#   - sqlmap   1.10.12   SQLI_DETECTION (M3)
#   - dalfox   2.13.1    XSS_DETECTION (M3; adapter supports both v2.13+ and v3.x)
#   - nuclei   3.3.9     CVE_SAFE_CHECK (M3; offline SHA-256 allowlisted templates)
#   - chromium (pw)      M1 browser recon, M3 BROWSER_INTERACTION, PDF render
#
# Build context is the REPO ROOT (needs src/ mcp_servers/ config/ tactics/ tests/):
#   docker build -t websec-injection -f deploy/e2e/Dockerfile .
# Run: see deploy/e2e/README.md

FROM python:3.12-slim

ENV DEBIAN_FRONTEND=noninteractive \
    PIP_NO_CACHE_DIR=1 \
    PLAYWRIGHT_BROWSERS_PATH=/ms-playwright

RUN apt-get update && apt-get install -y --no-install-recommends \
      git curl ca-certificates wget tar unzip \
    && rm -rf /var/lib/apt/lists/*

# opengrep (M2 static taint) — single static binary
RUN curl -fsSL -o /usr/local/bin/opengrep \
      https://github.com/opengrep/opengrep/releases/download/v2.1.0/opengrep_linux_x86 \
    && chmod +x /usr/local/bin/opengrep \
    && /usr/local/bin/opengrep --version

# sqlmap (M3 SQLI_DETECTION) — pure python, wrapped as a binary named `sqlmap`.
# Pinned to a release tag (was floating `master`).
RUN git clone --depth 1 --branch 1.10.12 https://github.com/sqlmapproject/sqlmap /opt/sqlmap \
    && printf '#!/bin/sh\nexec python3 /opt/sqlmap/sqlmap.py "$@"\n' > /usr/local/bin/sqlmap \
    && chmod +x /usr/local/bin/sqlmap

# dalfox (M3 XSS_DETECTION) — pinned v2.13.1 (adapter auto-detects v2 & v3)
RUN curl -fsSL -o /tmp/dalfox.tgz \
      https://github.com/hahwul/dalfox/releases/download/v2.13.1/dalfox-linux-amd64.tar.gz \
    && mkdir -p /tmp/dx && tar -xzf /tmp/dalfox.tgz -C /tmp/dx \
    && cp "$(find /tmp/dx -type f -executable | head -1)" /usr/local/bin/dalfox \
    && chmod +x /usr/local/bin/dalfox && rm -rf /tmp/dalfox.tgz /tmp/dx \
    && /usr/local/bin/dalfox version 2>&1 | head -2

# nuclei (M3 CVE_SAFE_CHECK) — pinned v3.3.9 for offline SHA-256 allowlisted templates
RUN curl -fsSL -o /tmp/nuclei.zip \
      https://github.com/projectdiscovery/nuclei/releases/download/v3.3.9/nuclei_3.3.9_linux_amd64.zip \
    && mkdir -p /tmp/nc && unzip -q /tmp/nuclei.zip -d /tmp/nc \
    && cp /tmp/nc/nuclei /usr/local/bin/nuclei \
    && chmod +x /usr/local/bin/nuclei && rm -rf /tmp/nuclei.zip /tmp/nc \
    && /usr/local/bin/nuclei -version 2>&1 | head -2

# SDK runtime deps — the FULL set from pyproject, never a cherry-picked subset.
# Missing tree-sitter* silently zeroes JS/TS route-binding (0 hypotheses, no error).
RUN pip install --no-cache-dir \
      "strands-agents>=1.58" "mcp>=2.1" "httpx>=0.28" "cryptography>=46" \
      "pydantic>=2.11" "pyyaml>=6" \
      "tree-sitter>=0.23" "tree-sitter-javascript>=0.23" "tree-sitter-typescript>=0.23" \
      "openai>=1.0" playwright

# Chromium for M1 browser recon, M3 BROWSER_INTERACTION, and headless-PDF render.
# libatomic1 is required by playwright's bundled node before `--with-deps` can run.
RUN apt-get update && apt-get install -y --no-install-recommends libatomic1 \
    && rm -rf /var/lib/apt/lists/* \
    && playwright install --with-deps chromium \
    && chmod -R a+rX /ms-playwright

# The SDK itself, COPYed IN so the image is self-contained.
# Note: tests/ is still kept because vertical/_wiring.py loads default tactic
# builders from tests/test_tactic_planning/_factories.py. examples/ is no longer
# needed after moving HTML/PDF rendering into src/websecuritycheck/results/.
COPY src/         /app/src/
COPY mcp_servers/ /app/mcp_servers/
COPY config/      /app/config/
COPY tactics/     /app/tactics/
COPY tests/       /app/tests/

RUN useradd -m -u 10001 -s /bin/sh websec \
    && chmod -R a+rX /app \
    && su -s /bin/sh websec -c "git config --global --add safe.directory /src && git config --global --add safe.directory /work"

ENV WEBSEC_OPENGREP_PATH=/usr/local/bin/opengrep \
    WEBSEC_SQLMAP_PATH=/usr/local/bin/sqlmap \
    WEBSEC_DALFOX_PATH=/usr/local/bin/dalfox \
    WEBSEC_NUCLEI_PATH=/usr/local/bin/nuclei \
    PYTHONPATH=/app/src:/app \
    PYTHONUNBUFFERED=1

# OCI metadata — GHCR's package page renders these (description + links to the
# repo and the usage docs) and auto-shows the `docker pull` command. Kept last
# so editing it never invalidates the heavy tool/dep layers above.
LABEL org.opencontainers.image.title="websec-injection" \
      org.opencontainers.image.description="WebSecuritySDK unified security scanner (audit, scan, full, doctor): opengrep + sqlmap + dalfox + nuclei + playwright, interactive HTML/PDF/SARIF/JSON reports." \
      org.opencontainers.image.source="https://github.com/bespokify/intern2026-securityscan" \
      org.opencontainers.image.documentation="https://github.com/bespokify/intern2026-securityscan/blob/main/deploy/e2e/README.md"

WORKDIR /app
USER websec
# `docker run <image> audit|scan|full|doctor ...` (legacy alias: predeploy)
ENTRYPOINT ["python3", "-m", "websecuritycheck"]
CMD ["--help"]
