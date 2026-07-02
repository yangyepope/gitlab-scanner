"""Idempotent DB migration bootstrap — run at container start (FIX-003).

The scanner's schema was historically created via SQLAlchemy `create_all`,
so production databases have every table but NO `alembic_version` row —
`alembic upgrade head` on such a DB would try to re-CREATE existing tables
and fail. This bootstrap adopts those databases safely:

  - alembic_version present            → `upgrade head`  (normal path)
  - absent but core tables exist       → `stamp head`     (adopt create_all DB)
  - absent and empty                   → `upgrade head`   (fresh DB, build all)

`stamp head` marks the DB as already-at-head without running DDL; the
pure-data FIX-002 migration is thereby skipped on adopted DBs, but
`upsert_finding` normalizes CWE ids on write so the data self-heals on the
next scan (documented in FIX-002).

Invoked by scripts/docker-entrypoint.sh. Safe to run every boot.
"""
from __future__ import annotations

import logging

from alembic import command
from alembic.config import Config
from sqlalchemy import create_engine, inspect

from app.core.config import settings

logger = logging.getLogger("db_bootstrap")

# A table that only exists once the findings schema has been built — its
# presence distinguishes an adopted create_all DB from an empty one.
_CORE_TABLE = "findings"


def _to_sync_url(url: str) -> str:
    """Async SQLAlchemy URL → sync driver for Alembic (mirrors env.py)."""
    return url.replace("+asyncpg", "+psycopg2").replace("+aiosqlite", "")


def decide_action(tables: set[str]) -> str:
    """Pure decision: 'upgrade' or 'stamp' given the DB's current tables."""
    if "alembic_version" in tables:
        return "upgrade"
    if _CORE_TABLE in tables:
        return "stamp"      # pre-existing create_all DB → adopt at head
    return "upgrade"        # fresh DB → build everything from migrations


def main() -> None:
    sync_url = _to_sync_url(settings.DATABASE_URL)
    engine = create_engine(sync_url, future=True)
    try:
        tables = set(inspect(engine).get_table_names())
    finally:
        engine.dispose()

    action = decide_action(tables)
    cfg = Config("alembic.ini")
    if action == "stamp":
        logger.warning(
            "db_bootstrap: found create_all-built DB with no alembic_version "
            "— stamping head to adopt it (no DDL re-run)"
        )
        command.stamp(cfg, "head")
    else:
        logger.info("db_bootstrap: alembic upgrade head")
        command.upgrade(cfg, "head")


if __name__ == "__main__":
    logging.basicConfig(level=logging.INFO)
    main()
