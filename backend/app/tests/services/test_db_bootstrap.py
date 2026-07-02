"""Tests for db_bootstrap decision logic (FIX-003)."""
from __future__ import annotations

from scripts.db_bootstrap import _to_sync_url, decide_action


def test_upgrade_when_alembic_version_present() -> None:
    # Normal migration-managed DB.
    assert decide_action({"findings", "alembic_version"}) == "upgrade"


def test_stamp_when_create_all_db_without_version() -> None:
    # Pre-existing create_all DB → adopt, don't re-run DDL.
    assert decide_action({"findings", "scan_runs", "finding_verdicts"}) == "stamp"


def test_upgrade_when_empty_db() -> None:
    # Fresh DB → build everything.
    assert decide_action(set()) == "upgrade"


def test_to_sync_url_conversions() -> None:
    assert _to_sync_url("postgresql+asyncpg://u:p@h/db") == "postgresql+psycopg2://u:p@h/db"
    assert _to_sync_url("sqlite+aiosqlite:///./x.db") == "sqlite:///./x.db"
