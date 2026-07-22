"""add project column to service-domain tables (multi-project M2 isolation)

Revision ID: f6a7b8c9d0e1
Revises: e5f6a7b8c9d0
Create Date: 2026-07-09 11:00:00.000000

FEAT-025 / ADR-0019 M2:数据隔离。给 10 张 service 域表加 `project` 列
(server_default 'default' → 存量行自动回填 default),建 project 索引;并把 4 张
含 service_name 的唯一约束并入 project(interfaces/knowledge/feign/profiles),
因为跨项目可能出现同名服务(如各自都有 config/resource)。scan_runs /
ai_plan_runs / interface_risk_runs 的唯一性已由 started_at / interface_id(全局
PK)保证,只加列不改约束。findings 靠 dedup_key(写入侧并入 project)去重,唯一
约束不变。空表/默认 = 行为不变。
"""
from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa


revision: str = "f6a7b8c9d0e1"
down_revision: Union[str, None] = "e5f6a7b8c9d0"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None

_TABLES = [
    "service_interfaces",
    "service_outbound_calls",
    "service_knowledge_docs",
    "service_feign_interfaces",
    "findings",
    "finding_groups",
    "scan_runs",
    "ai_plan_runs",
    "interface_risk_runs",
    "service_profiles",
]

# (table, uq_name, new column list) — uqs that must include project.
_UQ_CHANGES = [
    ("service_interfaces", "uq_interface",
     ["project", "service_name", "http_method", "path"]),
    ("service_knowledge_docs", "uq_knowledge_doc",
     ["project", "service_name", "sha", "doc_path"]),
    ("service_feign_interfaces", "uq_feign_iface",
     ["project", "service_name", "interface_fqn"]),
    ("service_profiles", "uq_service_profile_name",
     ["project", "service_name"]),
]


def upgrade() -> None:
    for t in _TABLES:
        op.add_column(
            t,
            sa.Column(
                "project", sa.String(), nullable=False,
                server_default="default",
            ),
        )
        op.create_index(f"ix_{t}_project", t, ["project"], unique=False)

    for table, uq, cols in _UQ_CHANGES:
        with op.batch_alter_table(table) as batch:
            batch.drop_constraint(uq, type_="unique")
            batch.create_unique_constraint(uq, cols)

    # findings.dedup_key gains a leading `project|` segment (FEAT-025). Existing
    # rows are all project 'default' → prefix them so the recomputed key on the
    # next scan matches (else every finding would re-insert as a duplicate).
    # One-shot (Alembic runs a revision once), so prefix unconditionally.
    op.execute("UPDATE findings SET dedup_key = 'default|' || dedup_key")


def downgrade() -> None:
    for table, uq, cols in _UQ_CHANGES:
        old = [c for c in cols if c != "project"]
        with op.batch_alter_table(table) as batch:
            batch.drop_constraint(uq, type_="unique")
            batch.create_unique_constraint(uq, old)
    for t in _TABLES:
        op.drop_index(f"ix_{t}_project", table_name=t)
        op.drop_column(t, "project")
