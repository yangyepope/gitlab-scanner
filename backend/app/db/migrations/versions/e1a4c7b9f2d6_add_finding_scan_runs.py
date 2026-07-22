"""add finding_scan_runs observation table

Revision ID: e1a4c7b9f2d6
Revises: d7e2f9a1c4b8
Create Date: 2026-07-08 15:00:00.000000

新增 finding↔scan_run 的 N:M 观测表,记录「一条 finding 在某次扫描里被看到过」。
支撑控制台服务详情页 Findings 标签「按扫描次数看该次真实产出」(方案 C)。

为什么需要:去重后每条 finding 只保留 first_seen/last_seen 的 run,无法回答
「第 N 次扫描到底产出了哪些 finding」。AI 引擎非确定性,每次命中的子集不同,
只有完整观测关系才能精确按扫描分组。写入见 writer.upsert_finding。

回填(best-effort 一次性近似):存量 finding 只有 last_seen_scan_run_id,
按它回填一行观测。真正的「每次扫描产出全集」要等各服务重扫后由 upsert_finding
逐步写全 —— 存量数据的按扫描视图在重扫前仍近似 last_seen 分组。
"""
from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa


# revision identifiers, used by Alembic.
revision: str = "e1a4c7b9f2d6"
down_revision: Union[str, None] = "d7e2f9a1c4b8"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    op.create_table(
        "finding_scan_runs",
        sa.Column("id", sa.Integer(), autoincrement=True, nullable=False),
        sa.Column("finding_id", sa.Integer(), nullable=False),
        sa.Column("scan_run_id", sa.Integer(), nullable=False),
        sa.Column("observed_at", sa.DateTime(), nullable=False),
        sa.ForeignKeyConstraint(
            ["finding_id"], ["findings.id"], ondelete="CASCADE",
        ),
        sa.ForeignKeyConstraint(
            ["scan_run_id"], ["scan_runs.id"], ondelete="CASCADE",
        ),
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint(
            "finding_id", "scan_run_id", name="uq_finding_scan_run",
        ),
    )
    op.create_index(
        "ix_finding_scan_run_run", "finding_scan_runs", ["scan_run_id"],
        unique=False,
    )
    op.create_index(
        "ix_finding_scan_run_finding", "finding_scan_runs", ["finding_id"],
        unique=False,
    )

    # 回填:存量 finding 按 last_seen_scan_run_id 记一行观测(一次性近似)。
    op.execute(
        """
        INSERT INTO finding_scan_runs (finding_id, scan_run_id, observed_at)
        SELECT id, last_seen_scan_run_id, last_seen_at
        FROM findings
        WHERE last_seen_scan_run_id IS NOT NULL
        """
    )


def downgrade() -> None:
    op.drop_index("ix_finding_scan_run_finding", table_name="finding_scan_runs")
    op.drop_index("ix_finding_scan_run_run", table_name="finding_scan_runs")
    op.drop_table("finding_scan_runs")
