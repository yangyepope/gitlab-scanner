"""add scan_runs trigger metadata

Revision ID: d7e2f9a1c4b8
Revises: a7f3c2d9b4e1
Create Date: 2026-07-08 10:00:00.000000

扫描任务触发来源(FEAT:扫描任务触发来源记录与展示)。每次扫描进入时携带
的 ChangeEvent(webhook push / merge_request,或控制台 /admin/scan 合成的
manual 事件)此前被丢弃;这里把「谁 / 以何种方式 / 在哪个分支+MR / 何时」
落到 scan_runs,供 /security/tasks 列表与扫描详情面板展示。

全部可空:存量行回填 NULL(前端渲染「—」);trigger_mr_iid 仅 merge_request
事件有值;triggered_at 为事件发生时刻,区别于 started_at 扫描实际开始时刻。
"""
from alembic import op
import sqlalchemy as sa


revision = "d7e2f9a1c4b8"
down_revision = "a7f3c2d9b4e1"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.add_column(
        "scan_runs",
        sa.Column("trigger_type", sa.String(), nullable=True),
    )
    op.add_column(
        "scan_runs",
        sa.Column("trigger_actor", sa.String(), nullable=True),
    )
    op.add_column(
        "scan_runs",
        sa.Column("trigger_ref", sa.String(), nullable=True),
    )
    op.add_column(
        "scan_runs",
        sa.Column("trigger_mr_iid", sa.Integer(), nullable=True),
    )
    op.add_column(
        "scan_runs",
        sa.Column("triggered_at", sa.DateTime(), nullable=True),
    )


def downgrade() -> None:
    op.drop_column("scan_runs", "triggered_at")
    op.drop_column("scan_runs", "trigger_mr_iid")
    op.drop_column("scan_runs", "trigger_ref")
    op.drop_column("scan_runs", "trigger_actor")
    op.drop_column("scan_runs", "trigger_type")
