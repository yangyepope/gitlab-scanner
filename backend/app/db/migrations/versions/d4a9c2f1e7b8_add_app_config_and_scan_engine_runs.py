"""add app_config + scan_engine_runs

Revision ID: d4a9c2f1e7b8
Revises: f2d6b4c8a1e0
Create Date: 2026-07-03 10:00:00.000000

Two new tables for the platform-configurability + cost-metrics feature:

1. `app_config` — sparse runtime override store, one row per overridden
   Settings field (key = Settings field name, value = JSON). Pushed onto
   the `settings` singleton at startup + after each admin write so the
   scanner picks up changes without a restart.

2. `scan_engine_runs` — per (scan_run, engine) cost + timing row:
   wall-clock elapsed, findings count, and (for LLM engines) token usage /
   model. Feeds the admin cost-stats endpoint.
"""
revision = "d4a9c2f1e7b8"
down_revision = "f2d6b4c8a1e0"
branch_labels = None
depends_on = None

from alembic import op
import sqlalchemy as sa


def upgrade() -> None:
    op.create_table(
        "app_config",
        sa.Column("key", sa.String(), nullable=False),
        sa.Column("value", sa.JSON(), nullable=True),
        sa.Column("updated_at", sa.DateTime(), nullable=False),
        sa.Column("updated_by", sa.String(), nullable=True),
        sa.PrimaryKeyConstraint("key"),
    )

    op.create_table(
        "scan_engine_runs",
        sa.Column("id", sa.Integer(), autoincrement=True, nullable=False),
        sa.Column("scan_run_id", sa.Integer(), nullable=False),
        sa.Column("engine_name", sa.String(), nullable=False),
        sa.Column("elapsed_seconds", sa.Float(), nullable=False),
        sa.Column("findings_count", sa.Integer(), nullable=False),
        sa.Column("input_tokens", sa.Integer(), nullable=True),
        sa.Column("output_tokens", sa.Integer(), nullable=True),
        sa.Column("model", sa.String(), nullable=True),
        sa.Column("status", sa.String(), nullable=False),
        sa.Column("finished_at", sa.DateTime(), nullable=False),
        sa.ForeignKeyConstraint(
            ["scan_run_id"], ["scan_runs.id"], ondelete="CASCADE",
        ),
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint(
            "scan_run_id", "engine_name", name="uq_scan_engine_run_unique",
        ),
    )
    op.create_index(
        "ix_scan_engine_run_scan", "scan_engine_runs", ["scan_run_id"],
        unique=False,
    )
    op.create_index(
        "ix_scan_engine_run_engine", "scan_engine_runs", ["engine_name"],
        unique=False,
    )


def downgrade() -> None:
    op.drop_index("ix_scan_engine_run_engine", table_name="scan_engine_runs")
    op.drop_index("ix_scan_engine_run_scan", table_name="scan_engine_runs")
    op.drop_table("scan_engine_runs")
    op.drop_table("app_config")
