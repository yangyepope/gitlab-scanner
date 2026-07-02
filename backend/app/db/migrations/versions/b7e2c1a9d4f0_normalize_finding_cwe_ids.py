"""Normalize findings.cwe_id to CWE-<int> (strip zero padding) — FIX-002.

Engines format CWE ids inconsistently (CodeQL `CWE-022` vs Trivy/AI
`CWE-22`); the ADR-0016 corroboration signature compares them as strings,
so identical CWEs never joined across engines. `upsert_finding` now
normalizes on write; this migration repairs rows written before that.

Revision ID: b7e2c1a9d4f0
Revises: a1c7d9e2f4b3
Create Date: 2026-07-02
"""
from __future__ import annotations

import re

import sqlalchemy as sa
from alembic import op

# revision identifiers, used by Alembic.
revision = "b7e2c1a9d4f0"
down_revision = "a1c7d9e2f4b3"
branch_labels = None
depends_on = None

_CWE_RE = re.compile(r"(?i)^\s*(?:CWE-)?0*(\d+)\s*$")


def upgrade() -> None:
    bind = op.get_bind()
    rows = bind.execute(sa.text(
        "SELECT id, cwe_id FROM findings WHERE cwe_id IS NOT NULL"
    )).fetchall()
    for row_id, cwe_id in rows:
        m = _CWE_RE.match(cwe_id or "")
        if not m:
            continue
        canonical = f"CWE-{int(m.group(1))}"
        if canonical != cwe_id:
            bind.execute(
                sa.text("UPDATE findings SET cwe_id = :c WHERE id = :i"),
                {"c": canonical, "i": row_id},
            )


def downgrade() -> None:
    # Zero-padding is engine-specific formatting noise; the original
    # per-row padding is not recoverable, and canonical values remain
    # valid CWE ids — nothing to restore.
    pass
