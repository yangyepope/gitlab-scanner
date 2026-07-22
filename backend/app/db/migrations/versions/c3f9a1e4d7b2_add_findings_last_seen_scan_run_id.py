"""add findings.last_seen_scan_run_id

Revision ID: c3f9a1e4d7b2
Revises: b8c4e1f7a2d3
Create Date: 2026-07-07 10:00:00.000000

给每条 finding 记录「最后一次被哪个 scan_run 观测到」,支撑控制台服务详情页
Findings 标签的「最近 N 次扫描」过滤(FEAT)。

为什么存精确 run id 而不是靠 last_seen_sha 反推:同一 commit 可能被重复触发
扫描(多个 run 共享同一 sha),按 sha 匹配会把「本次没扫到」的旧 finding 误算进
最近扫描。存精确 run id 从写入源头就精确(见 writer.upsert_finding)。

回填(best-effort):历史行按 (service_name, last_seen_sha) 匹配该服务 sha 相同、
started_at 最新的 run。匹配不到的旧行保持 NULL —— 它们在「最近 N 次」视图里不
显示,直到下次扫描把 last_seen_scan_run_id 精确刷新。这是历史数据的一次性近似,
不影响新扫描的精确性。
"""
from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa


# revision identifiers, used by Alembic.
revision: str = "c3f9a1e4d7b2"
down_revision: Union[str, None] = "b8c4e1f7a2d3"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    # batch_alter_table:SQLite 无法就地 ALTER FK,靠 copy-and-move 重建表;
    # Postgres 下 batch 模式等价于普通 ALTER(见 e8a79a07a5e7 先例)。
    with op.batch_alter_table("findings") as batch_op:
        batch_op.add_column(
            sa.Column("last_seen_scan_run_id", sa.Integer(), nullable=True)
        )
        batch_op.create_foreign_key(
            "fk_findings_last_seen_scan_run_id",
            "scan_runs",
            ["last_seen_scan_run_id"], ["id"],
            ondelete="SET NULL",
        )
    op.create_index(
        "ix_findings_last_run", "findings", ["last_seen_scan_run_id"],
        unique=False,
    )

    # 回填历史数据。相关子查询在 SQLite / Postgres 上语义一致。
    op.execute(
        """
        UPDATE findings
        SET last_seen_scan_run_id = (
            SELECT sr.id FROM scan_runs sr
            WHERE sr.service_name = findings.service_name
              AND sr.sha = findings.last_seen_sha
            ORDER BY sr.started_at DESC
            LIMIT 1
        )
        WHERE last_seen_sha IS NOT NULL
        """
    )


def downgrade() -> None:
    op.drop_index("ix_findings_last_run", table_name="findings")
    with op.batch_alter_table("findings") as batch_op:
        batch_op.drop_constraint(
            "fk_findings_last_seen_scan_run_id", type_="foreignkey"
        )
        batch_op.drop_column("last_seen_scan_run_id")
