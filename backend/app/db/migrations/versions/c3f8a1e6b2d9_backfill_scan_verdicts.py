"""Backfill finding_verdicts(layer="scan") from legacy raw_output['verifier'].

Scan-time verifier verdicts used to live in `findings.raw_output['verifier']`
(JSON blob). They now live in `finding_verdicts(layer="scan")` — single
source of truth alongside post_process verdicts (see the verifier
unification changelog). This migration copies existing blobs into rows.

Additive + idempotent + non-destructive:
  - only INSERTs a verdict for a finding that has NO verdict yet (preserves
    the at-most-one is_current invariant);
  - leaves raw_output untouched (legacy archive);
  - downgrade deletes the layer="scan" rows it could have created.

Revision ID: c3f8a1e6b2d9
Revises: b7e2c1a9d4f0
Create Date: 2026-07-02
"""
from __future__ import annotations

import json
from datetime import datetime

import sqlalchemy as sa
from alembic import op

revision = "c3f8a1e6b2d9"
down_revision = "b7e2c1a9d4f0"
branch_labels = None
depends_on = None


def _as_dict(raw) -> dict | None:
    if isinstance(raw, dict):
        return raw
    if isinstance(raw, str):
        try:
            obj = json.loads(raw)
            return obj if isinstance(obj, dict) else None
        except (ValueError, TypeError):
            return None
    return None


def upgrade() -> None:
    bind = op.get_bind()
    now = datetime.now()
    rows = bind.execute(sa.text(
        "SELECT id, raw_output FROM findings WHERE engine LIKE 'ai\\_%' ESCAPE '\\'"
    )).fetchall()

    for finding_id, raw in rows:
        blob = _as_dict(raw)
        ver = blob.get("verifier") if blob else None
        if not isinstance(ver, dict):
            continue
        # Don't clobber the at-most-one-current invariant.
        existing = bind.execute(
            sa.text("SELECT 1 FROM finding_verdicts WHERE finding_id = :i LIMIT 1"),
            {"i": finding_id},
        ).first()
        if existing:
            continue
        confidence = str(ver.get("confidence", "medium")).lower()
        if confidence not in ("high", "medium", "low"):
            confidence = "medium"
        verdict = "false_positive" if bool(ver.get("refuted", False)) else "true_positive"
        bind.execute(
            sa.text(
                "INSERT INTO finding_verdicts "
                "(finding_id, verdict, confidence, reasoning, layer, is_current, created_at) "
                "VALUES (:fid, :v, :c, :r, 'scan', :cur, :ts)"
            ),
            {
                "fid": finding_id, "v": verdict, "c": confidence,
                "r": ver.get("reason"), "cur": True, "ts": now,
            },
        )


def downgrade() -> None:
    op.get_bind().execute(sa.text(
        "DELETE FROM finding_verdicts WHERE layer = 'scan'"
    ))
