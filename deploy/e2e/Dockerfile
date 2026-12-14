# Reproducible runtime for the A05 injection vertical (M1 recon -> M2 opengrep
# taint -> M3 sqlmap/dalfox -> HTML/PDF report).
#
# The vertical depends on external binaries that are painful to install and
# VERSION-SENSITIVE. Those versions are a contract here, not a convenience:
#   - opengrep 2.1.0     static taint (M2)
#   - dalfox   2.13.1    XSS_DETECTION (M3). The adapter targets the dalfox v2
#                        CLI; v3 renamed/removed flags (--no-spinner,
#                        --skip-headless, --only-poc) and breaks it. Do NOT bump
#                        to v3 without updating mcp_servers/.../validation/dalfox.py.
#   - sqlmap   (git)     SQLI_DETECTION (M3). TODO: pin to a release tag.
#   - chromium (pw)      headless PDF render in results report
#
# Build:  docker build -t websec-e2e deploy/e2e
# Run:    see deploy/e2e/README.md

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

# sqlmap (M3 SQLI_DETECTION) — pure python, wrapped as a binary named `sqlmap`
RUN git clone --depth 1 https://github.com/sqlmapproject/sqlmap /opt/sqlmap \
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

# Opengrep provenance snapshot shells out to git on the mounted repo.
RUN git config --global --add safe.directory '*'

COPY launch_e2e.py /launch_e2e.py

ENV WEBSEC_OPENGREP_PATH=/usr/local/bin/opengrep \
    WEBSEC_SQLMAP_PATH=/usr/local/bin/sqlmap \
    WEBSEC_DALFOX_PATH=/usr/local/bin/dalfox

WORKDIR /work
ENTRYPOINT ["python3", "/launch_e2e.py"]
