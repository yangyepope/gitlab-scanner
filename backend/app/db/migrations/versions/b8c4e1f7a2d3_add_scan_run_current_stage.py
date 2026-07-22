"""add scan_runs.current_stage

Revision ID: b8c4e1f7a2d3
Revises: e5b1d3a8c9f4
Create Date: 2026-07-06 14:00:00.000000

Human-facing "currently executing stage" marker for the scan-progress feature
(FEAT-011). A per-scan step-boundary write records which stage is running
('source_fetch', 'engine:CodeQLEngine', 'finding_review', ...); the admin
scan-run detail API surfaces it so the console can show live progress.
Cleared to NULL on clean close; retained on timeout/abort to show where a
dead scan stopped.
"""
from alembic import op
import sqlalchemy as sa


revision = "b8c4e1f7a2d3"
down_revision = "e5b1d3a8c9f4"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.add_column(
        "scan_runs",
        sa.Column("current_stage", sa.String(), nullable=True),
    )


def downgrade() -> None:
    op.drop_column("scan_runs", "current_stage")
