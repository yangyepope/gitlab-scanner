# syntax=docker/dockerfile:1
#
# Scanner runtime image. Contains:
#   - Python 3.13 + project deps (incl. Semgrep)
#   - JDK 17 + Maven (for compiling Java projects we scan)
#   - All OSS tools downloaded by bin/install-tools.sh:
#       Trivy, Trufflehog, Gitleaks, Nuclei (DAST), CodeQL, SpotBugs,
#       Find-Sec-Bugs, codebase-memory-mcp (AI call-graph source)
#   - Node tools installed in the runtime stage: Claude Code CLI, retire.js
#   - Docker CLI (client only) — launches sibling DAST containers (ZAP) via
#     the mounted docker.sock (FEAT-036)
#   - Bandit ships via pip (in pyproject deps)
#
# Two stage build — keeps the runtime image lean by extracting only
# the artifacts we need from the toolchain layer.

# ────────────────────────────────────────────────────────────────────
# Stage 1 — toolchain: download OSS scanners (~2 GB combined)
# ────────────────────────────────────────────────────────────────────
FROM debian:bookworm-slim AS toolchain

RUN apt-get update && apt-get install -y --no-install-recommends \
        ca-certificates curl tar gzip xz-utils unzip \
    && rm -rf /var/lib/apt/lists/*

ENV SCANNER_TOOLS_DIR=/opt/scanner-tools

COPY bin/install-tools.sh /tmp/install-tools.sh
RUN bash /tmp/install-tools.sh && rm /tmp/install-tools.sh

# ────────────────────────────────────────────────────────────────────
# Stage 2 — runtime: Python + JDK + the downloaded scanners
# ────────────────────────────────────────────────────────────────────
FROM python:3.14-slim AS runtime

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1 \
    SCANNER_TOOLS_DIR=/opt/scanner-tools \
    DEBIAN_FRONTEND=noninteractive

# OS deps:
#   - openjdk-21-jdk-headless: required by SpotBugs CLI + for compiling target Java services.
#                              JDK 21 is the default on Debian Trixie (which python:3.13-slim
#                              is based on); SpotBugs 4.10+ supports it. Older JDK 17 is not
#                              packaged on Trixie.
#   - maven:                    builds projects with pom.xml
#   - git:                      gradle wrappers + future git-history scanning
#   - curl, ca-certificates:    HTTPS to GitLab + tool downloads at runtime
# Gradle deliberately NOT installed: each project ships its own gradlew wrapper.
RUN apt-get update && apt-get install -y --no-install-recommends \
        openjdk-21-jdk-headless \
        maven \
        git \
        curl \
        ca-certificates \
        tini \
        gnupg \
    && rm -rf /var/lib/apt/lists/*

# Node.js + Claude Code CLI — used by the ClaudeCliAIClient AI backend
# (LLM_CLIENT_TYPE=claude_cli). The CLI authenticates via the
# ANTHROPIC_AUTH_TOKEN + ANTHROPIC_BASE_URL env vars that docker-compose
# passes through from the host. See [[anthropic-gateway]] memory for
# why we use the CLI path instead of direct Messages API.
# retire.js is also installed here (npm package, needs Node) — the
# toolchain stage that runs install-tools.sh has no npm, so RetireEngine's
# binary is provisioned in the runtime stage instead.
RUN curl -fsSL https://deb.nodesource.com/setup_22.x | bash - \
    && apt-get install -y --no-install-recommends nodejs \
    && rm -rf /var/lib/apt/lists/* \
    && npm install -g @anthropic-ai/claude-code retire

# Docker CLI (client only, no daemon) — lets the scanner launch sibling
# DAST containers (ZAP/sqlmap) via the mounted docker.sock (FEAT-036).
# Only the CLI is installed; the host's docker daemon does the work. nuclei
# needs none of this (in-image binary); this is for containerized engines.
RUN install -m 0755 -d /etc/apt/keyrings \
    && curl -fsSL https://download.docker.com/linux/debian/gpg \
        -o /etc/apt/keyrings/docker.asc \
    && chmod a+r /etc/apt/keyrings/docker.asc \
    && echo "deb [arch=$(dpkg --print-architecture) signed-by=/etc/apt/keyrings/docker.asc] https://download.docker.com/linux/debian $(. /etc/os-release && echo \"$VERSION_CODENAME\") stable" \
        > /etc/apt/sources.list.d/docker.list \
    && apt-get update \
    && apt-get install -y --no-install-recommends docker-ce-cli \
    && rm -rf /var/lib/apt/lists/*

# Bring in pre-downloaded OSS tools from the toolchain stage.
COPY --from=toolchain ${SCANNER_TOOLS_DIR} ${SCANNER_TOOLS_DIR}

# CodeQL ships precompiled .qlx query files with mode 600 (owner-read
# only) inside its tarball. When the non-root `scanner` user can't read
# them, CodeQL silently falls back to recompiling every query from
# source on each scan — 30-90s per query × 80 queries = the scan times
# out before producing findings. `a+rX` grants world read on files and
# search-enter on dirs; harmless for what's effectively static tooling.
RUN chmod -R a+rX ${SCANNER_TOOLS_DIR}

# Make every binary discoverable on PATH and bind the engine config to
# absolute paths. Mirrors bin/env.sh — keep them in sync if you add a tool.
ENV PATH="${SCANNER_TOOLS_DIR}/bin:${PATH}" \
    TRIVY_BINARY=${SCANNER_TOOLS_DIR}/bin/trivy \
    TRUFFLEHOG_BINARY=${SCANNER_TOOLS_DIR}/bin/trufflehog \
    GITLEAKS_BINARY=${SCANNER_TOOLS_DIR}/bin/gitleaks \
    NUCLEI_BINARY=${SCANNER_TOOLS_DIR}/bin/nuclei \
    RETIRE_BINARY=retire \
    CODEQL_BINARY=${SCANNER_TOOLS_DIR}/bin/codeql \
    SPOTBUGS_BINARY=${SCANNER_TOOLS_DIR}/bin/spotbugs \
    SPOTBUGS_FINDSECBUGS_JAR=${SCANNER_TOOLS_DIR}/lib/findsecbugs-plugin.jar \
    DEPENDENCY_CHECK_BINARY=${SCANNER_TOOLS_DIR}/bin/dependency-check \
    DEPENDENCY_CHECK_DATA_DIR=/var/cache/dependency-check \
    MEMORY_GRAPH_BINARY=${SCANNER_TOOLS_DIR}/bin/codebase-memory-mcp \
    JAVA_BUILD_MAVEN_BINARY=mvn \
    JAVA_BUILD_GRADLE_BINARY=gradle

WORKDIR /app

# Python deps — separate layer for cache locality across code changes.
COPY backend/pyproject.toml ./
RUN pip install --upgrade pip && pip install .

# Rule data — loaded at runtime by app/services/rules/*.py via relative
# `data/rules/...` paths. The runtime payload lives at `backend/data/`
# (rules/ + codeql_queries/), NOT the repo-root `data/` which is the
# raw data staging area. Keep this BEFORE the app COPY so changes to
# rule files don't invalidate the app code layer.
COPY backend/data ./data

# Alembic config — needed so the entrypoint can run migrations in-image.
# (migrations themselves live under app/db/migrations, copied with the app.)
COPY backend/alembic.ini ./

# App code last so most rebuilds skip all earlier layers.
COPY backend/app ./app

# Operational scripts (smoke tests, demos, one-off utilities). Sit
# beside the app so `python -m scripts.smoke_scan` works from /app.
COPY backend/scripts ./scripts
RUN chmod +x /app/scripts/docker-entrypoint.sh

# Non-root user. tools/cache need ownership so mvn/gradle can write to
# ~/.m2 / ~/.gradle within the container.
# Pre-create /home/scanner/.m2 so that when the docker named volume
# `maven-cache` is mounted there on first run, it inherits scanner's
# ownership. Without this seed, the volume mountpoint comes up
# root-owned and mvn fails with "Could not create local repository".
RUN useradd --create-home --shell /bin/bash scanner \
    && chown -R scanner:scanner /app \
    && mkdir -p /var/cache/gitlab-scanner \
    && chown -R scanner:scanner /var/cache/gitlab-scanner \
    && mkdir -p /var/cache/dependency-check \
    && chown -R scanner:scanner /var/cache/dependency-check \
    && mkdir -p /var/cache/dast \
    && chown -R scanner:scanner /var/cache/dast \
    && chmod 0777 /var/cache/dast \
    && mkdir -p /home/scanner/.m2/repository \
    && chown -R scanner:scanner /home/scanner/.m2
USER scanner

EXPOSE 8000

HEALTHCHECK --interval=30s --timeout=5s --start-period=10s \
    CMD python -c "import urllib.request,sys; \
sys.exit(0 if urllib.request.urlopen('http://localhost:8000/healthz').status==200 else 1)"

# tini reaps zombie subprocesses (mvn / spotbugs / codeql / etc.).
# The entrypoint script runs the DB migration bootstrap, then execs CMD.
ENTRYPOINT ["/usr/bin/tini", "--", "/app/scripts/docker-entrypoint.sh"]
CMD ["uvicorn", "app.main:app", "--host", "0.0.0.0", "--port", "8000"]
