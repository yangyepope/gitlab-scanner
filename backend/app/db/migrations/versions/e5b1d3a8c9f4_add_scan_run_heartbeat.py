"""add scan_runs.last_heartbeat

Revision ID: e5b1d3a8c9f4
Revises: d4a9c2f1e7b8
Create Date: 2026-07-06 10:00:00.000000

Liveness column for the scan-run heartbeat / stale-sweep feature (FEAT-010).

A per-scan heartbeat task refreshes `last_heartbeat` while the scan runs; a
background sweeper marks running rows whose heartbeat (or `started_at` when
NULL — e.g. rows created before this migration) is older than the configured
timeout as `status='timed_out'`. Fixes scan rows stuck at 'running' forever
when the process dies without closing them.
"""
revision = "e5b1d3a8c9f4"
down_revision = "d4a9c2f1e7b8"
branch_labels = None
depends_on = None

from alembic import op
import sqlalchemy as sa


def upgrade() -> None:
    op.add_column(
        "scan_runs",
        sa.Column("last_heartbeat", sa.DateTime(), nullable=True),
    )


def downgrade() -> None:
    op.drop_column("scan_runs", "last_heartbeat")
