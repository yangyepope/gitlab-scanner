#!/bin/sh
# Container entrypoint (scanner service) — FIX-003.
#
# Runs the idempotent DB migration bootstrap, then execs the CMD (uvicorn).
# tini is PID 1 (see Dockerfile ENTRYPOINT); `exec` keeps it that way so
# subprocess reaping still works.
#
# The nvd-sync service overrides `entrypoint` in docker-compose, so it
# bypasses this script entirely — only the scanner runs migrations.
# Set RUN_MIGRATIONS=false to skip (e.g. a read-only replica).
set -e

if [ "${RUN_MIGRATIONS:-true}" = "true" ]; then
    echo "[entrypoint] DB migration bootstrap..."
    python -m scripts.db_bootstrap
fi

exec "$@"
