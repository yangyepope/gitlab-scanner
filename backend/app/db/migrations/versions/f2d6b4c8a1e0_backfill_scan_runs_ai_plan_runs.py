"""backfill scan_runs + ai_plan_runs into migration history

Revision ID: f2d6b4c8a1e0
Revises: c3f8a1e6b2d9
Create Date: 2026-07-06 12:00:00.000000

`scan_runs` and `ai_plan_runs` (the scan-resume checkpoint tables, task #174)
were historically created via SQLAlchemy `create_all` and never landed in the
migration history — so a fresh `alembic upgrade head` on an empty DB never built
them, and the very next migration (d4a9c2f1e7b8) creates `scan_engine_runs` with
an FK to `scan_runs.id`, which fails on Postgres when `scan_runs` is absent.

This migration slots in *before* d4a9c2f1e7b8 and backfills both tables so the
full chain builds a complete schema from empty. It is idempotent: on an existing
create_all-built DB (production, adopted via `stamp head` per FIX-003) the tables
already exist and creation is skipped, so re-running is harmless regardless of
where such a DB is stamped.

`scan_runs` is created here in its PRE-heartbeat shape (no `last_heartbeat`);
the later e5b1d3a8c9f4 migration adds that column, keeping the linear history
consistent (build here → evolve there).
"""
from alembic import op
import sqlalchemy as sa


revision = "f2d6b4c8a1e0"
down_revision = "c3f8a1e6b2d9"
branch_labels = None
depends_on = None


def upgrade() -> None:
    bind = op.get_bind()
    existing = set(sa.inspect(bind).get_table_names())

    if "scan_runs" not in existing:
        op.create_table(
            "scan_runs",
            sa.Column("id", sa.Integer(), autoincrement=True, nullable=False),
            sa.Column("service_name", sa.String(), nullable=False),
            sa.Column("sha", sa.String(), nullable=False),
            sa.Column("started_at", sa.DateTime(), nullable=False),
            sa.Column("finished_at", sa.DateTime(), nullable=True),
            sa.Column("status", sa.String(), nullable=False),
            sa.Column("engines_completed", sa.JSON(), nullable=False),
            sa.Column("phases_completed", sa.JSON(), nullable=False),
            sa.Column("resume_count", sa.Integer(), nullable=False),
            sa.PrimaryKeyConstraint("id"),
            sa.UniqueConstraint(
                "service_name", "sha", "started_at",
                name="uq_scan_run_svc_sha_start",
            ),
        )
        op.create_index(
            "ix_scan_run_resume",
            "scan_runs", ["service_name", "sha", "status"], unique=False,
        )

    if "ai_plan_runs" not in existing:
        op.create_table(
            "ai_plan_runs",
            sa.Column("id", sa.Integer(), autoincrement=True, nullable=False),
            sa.Column("service_name", sa.String(), nullable=False),
            sa.Column("sha", sa.String(), nullable=False),
            sa.Column("engine_name", sa.String(), nullable=False),
            sa.Column("interface_id", sa.Integer(), nullable=False),
            sa.Column("category_name", sa.String(), nullable=False),
            sa.Column("prompt_version", sa.String(), nullable=False),
            sa.Column("finished_at", sa.DateTime(), nullable=False),
            sa.Column("findings_count", sa.Integer(), nullable=False),
            sa.Column("outcome", sa.String(), nullable=False),
            sa.PrimaryKeyConstraint("id"),
            sa.UniqueConstraint(
                "service_name", "sha", "engine_name", "interface_id",
                "category_name", "prompt_version",
                name="uq_ai_plan_run_unique",
            ),
        )
        op.create_index(
            "ix_ai_plan_resume",
            "ai_plan_runs", ["service_name", "sha", "engine_name"],
            unique=False,
        )


def downgrade() -> None:
    bind = op.get_bind()
    existing = set(sa.inspect(bind).get_table_names())

    if "ai_plan_runs" in existing:
        op.drop_index("ix_ai_plan_resume", table_name="ai_plan_runs")
        op.drop_table("ai_plan_runs")
    if "scan_runs" in existing:
        op.drop_index("ix_scan_run_resume", table_name="scan_runs")
        op.drop_table("scan_runs")
