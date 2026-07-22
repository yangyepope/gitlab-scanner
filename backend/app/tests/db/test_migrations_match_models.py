"""Tripwire: migration history must build the same schema as the models.

Guards against the FIX-005 class of bug — a table declared on a model but
created only via `create_all`, never added to Alembic. Such a table is missing
from a fresh `alembic upgrade head` (and can break a later migration that FKs
to it). This test fails the moment any model table is absent from the full
migration chain, forcing the author to add a create_table migration.
"""
from __future__ import annotations

import os
import sqlite3
import subprocess
import sys
from pathlib import Path

import pytest

from app.db.models import Base

# backend/ dir (holds alembic.ini) — this file is app/tests/db/...
_BACKEND_DIR = Path(__file__).resolve().parents[3]


def test_upgrade_head_builds_all_model_tables(tmp_path) -> None:
    db_file = tmp_path / "chain.db"
    env = dict(os.environ, DATABASE_URL=f"sqlite+aiosqlite:///{db_file}")

    result = subprocess.run(
        [sys.executable, "-m", "alembic", "upgrade", "head"],
        cwd=_BACKEND_DIR,
        env=env,
        capture_output=True,
        text=True,
    )
    assert result.returncode == 0, (
        f"alembic upgrade head failed:\n{result.stdout}\n{result.stderr}"
    )

    conn = sqlite3.connect(db_file)
    try:
        built = {
            r[0] for r in conn.execute(
                "SELECT name FROM sqlite_master WHERE type='table'"
            )
        }
    finally:
        conn.close()
    built -= {"alembic_version", "sqlite_sequence"}

    model_tables = set(Base.metadata.tables.keys())
    missing = model_tables - built
    assert not missing, (
        f"tables on models but not built by `alembic upgrade head`: "
        f"{sorted(missing)} — add a create_table migration for them"
    )
