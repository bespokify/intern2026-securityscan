# Self-contained runtime for the A05 injection vertical (M1 recon -> M2 opengrep
# taint -> M3 sqlmap/dalfox -> HTML/PDF report). The SDK code is COPYed IN, so a
# user runs `docker run <image> scan ...` and only mounts THEIR source + output.
#
# The vertical depends on external binaries that are painful to install and
# VERSION-SENSITIVE. Those versions are a contract here, not a convenience:
#   - opengrep 2.1.0     static taint (M2)
#   - dalfox   2.13.1    XSS_DETECTION (M3). The adapter targets the dalfox v2
#                        CLI; v3 renamed/removed flags (--no-spinner,
#                        --skip-headless, --only-poc) and breaks it. Do NOT bump
#                        to v3 without updating mcp_servers/.../validation/dalfox.py.
#   - sqlmap   1.10.12   SQLI_DETECTION (M3), pinned to a release tag.
#   - chromium (pw)      headless PDF render in results report
#
# Build context is the REPO ROOT (needs src/ tests/ examples/ config/ tactics/):
#   docker build -t websec-injection -f deploy/e2e/Dockerfile .
# Run: see deploy/e2e/README.md

FROM python:3.12-slim

ENV DEBIAN_FRONTEND=noninteractive PIP_NO_CACHE_DIR=1

RUN apt-get update && apt-get install -y --no-install-recommends \
      git curl ca-certificates wget tar \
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

# dalfox (M3 XSS_DETECTION) — v2.x only (see version contract above)
RUN curl -fsSL -o /tmp/dalfox.tgz \
      https://github.com/hahwul/dalfox/releases/download/v2.13.1/dalfox-linux-amd64.tar.gz \
    && mkdir -p /tmp/dx && tar -xzf /tmp/dalfox.tgz -C /tmp/dx \
    && cp "$(find /tmp/dx -type f -executable | head -1)" /usr/local/bin/dalfox \
    && chmod +x /usr/local/bin/dalfox && rm -rf /tmp/dalfox.tgz /tmp/dx \
    && /usr/local/bin/dalfox version 2>&1 | head -2

# SDK runtime deps — the FULL set from pyproject, never a cherry-picked subset.
# Missing tree-sitter* silently zeroes JS/TS route-binding (0 hypotheses, no error).
RUN pip install --no-cache-dir \
      "strands-agents>=1.58" "mcp>=2.1" "httpx>=0.28" "cryptography>=46" \
      "pydantic>=2.11" "pyyaml>=6" \
      "tree-sitter>=0.23" "tree-sitter-javascript>=0.23" "tree-sitter-typescript>=0.23" \
      "openai>=1.0" playwright

# Chromium for the headless-PDF step (results report). libatomic1 is required by
# playwright's bundled node before `--with-deps` can run.
RUN apt-get update && apt-get install -y --no-install-recommends libatomic1 \
    && rm -rf /var/lib/apt/lists/*
RUN playwright install --with-deps chromium

# Opengrep provenance snapshot shells out to git on the (user-mounted) source.
RUN git config --global --add safe.directory '*'

# The SDK itself, COPYed IN so the image is self-contained. The runtime resolves
# tests/ and examples/ relative to src/ (parents[3]), so the tree must mirror the
# repo layout under /app. tests/ + examples/ are still here only because the
# default wiring + report renderer import them (transitional; milestones 2-3
# move them into src/, after which both COPYs drop).
COPY src/         /app/src/
COPY mcp_servers/ /app/mcp_servers/
COPY config/      /app/config/
COPY tactics/     /app/tactics/
COPY tests/       /app/tests/
COPY examples/    /app/examples/

ENV WEBSEC_OPENGREP_PATH=/usr/local/bin/opengrep \
    WEBSEC_SQLMAP_PATH=/usr/local/bin/sqlmap \
    WEBSEC_DALFOX_PATH=/usr/local/bin/dalfox \
    PYTHONPATH=/app/src:/app \
    PYTHONUNBUFFERED=1

# OCI metadata — GHCR's package page renders these (description + links to the
# repo and the usage docs) and auto-shows the `docker pull` command. Kept last
# so editing it never invalidates the heavy tool/dep layers above.
LABEL org.opencontainers.image.title="websec-injection" \
      org.opencontainers.image.description="A05 injection vertical (SQLi/XSS, white-box): one docker run — opengrep taint + sqlmap/dalfox live validation, HTML/PDF report." \
      org.opencontainers.image.source="https://github.com/bespokify/intern2026-securityscan" \
      org.opencontainers.image.documentation="https://github.com/bespokify/intern2026-securityscan/blob/main/deploy/e2e/README.md"

WORKDIR /app
# `docker run <image> scan --target ... --source /src ...`
ENTRYPOINT ["python3", "-m", "websecuritycheck"]
CMD ["--help"]
