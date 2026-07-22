"""add scan_runs.current_stage_started_at

Revision ID: a7f3c2d9b4e1
Revises: c3f9a1e4d7b2
Create Date: 2026-07-07 09:30:00.000000

Timestamp of when the in-flight stage began, set alongside `current_stage`
(FEAT-011 progress). Lets the console show how long the currently-executing
stage/engine has been running — the per-engine `elapsed_seconds` in
`scan_engine_runs` is only written once an engine finishes, so a long-running
engine (e.g. ai_sonnet on a big monorepo) otherwise shows no timer at all.
"""
revision = "a7f3c2d9b4e1"
down_revision = "c3f9a1e4d7b2"
branch_labels = None
depends_on = None

from alembic import op
import sqlalchemy as sa


def upgrade() -> None:
    op.add_column(
        "scan_runs",
        sa.Column("current_stage_started_at", sa.DateTime(), nullable=True),
    )


def downgrade() -> None:
    op.drop_column("scan_runs", "current_stage_started_at")
