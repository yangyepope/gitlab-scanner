"""add dast_runs table

Revision ID: a3b8e2c1d5f9
Revises: f2a9c6d4e7b1
Create Date: 2026-07-16 13:00:00.000000

DAST(主动扫描)运行记录表(FEAT-035)。独立于 scan_runs——DAST 是靶子驱动、
无源码 sha / SAST 阶段流水线,复用会撑坏 SAST 的进度派生(FIX-010)。

skip_reason 记录未获授权(scope gate 拒绝)的原因,让"拒扫"成为可区分的审计行
而非静默 no-op(FIX-007)。engines 为 JSON,新增 DAST 引擎不必改 schema。
"""
from alembic import op
import sqlalchemy as sa


revision = "a3b8e2c1d5f9"
down_revision = "f2a9c6d4e7b1"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table(
        "dast_runs",
        sa.Column("id", sa.Integer(), autoincrement=True, nullable=False),
        sa.Column("project", sa.String(), nullable=False),
        sa.Column("service_name", sa.String(), nullable=False),
        sa.Column("target_url", sa.String(), nullable=True),
        sa.Column("status", sa.String(), nullable=False),
        sa.Column("skip_reason", sa.String(), nullable=True),
        sa.Column("engines", sa.JSON(), nullable=True),
        sa.Column("findings_total", sa.Integer(), nullable=False),
        sa.Column("triggered_by", sa.String(), nullable=True),
        sa.Column("started_at", sa.DateTime(), nullable=False),
        sa.Column("finished_at", sa.DateTime(), nullable=True),
        sa.PrimaryKeyConstraint("id"),
    )
    op.create_index(
        "ix_dast_run_service", "dast_runs", ["project", "service_name"],
    )
    op.create_index("ix_dast_run_status", "dast_runs", ["status"])
    op.create_index("ix_dast_runs_project", "dast_runs", ["project"])


def downgrade() -> None:
    op.drop_index("ix_dast_runs_project", table_name="dast_runs")
    op.drop_index("ix_dast_run_status", table_name="dast_runs")
    op.drop_index("ix_dast_run_service", table_name="dast_runs")
    op.drop_table("dast_runs")
