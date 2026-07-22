"""add ai_custom_rules table (operator-authored reference rules)

Revision ID: c3d4e5f6a7b8
Revises: b2c3d4e5f6a7
Create Date: 2026-07-08 22:00:00.000000

FEAT-021 阶段 B2:内置规则库(master_rules + ASVS)是磁盘只读;本表让控制台加
自定义规则,经 rules.custom_store.DbRuleSource 并进同一 RulesRegistry,热加载。
只建空表;快照在启动 / 写入时从本表刷新。空表 = 无自定义规则 = 行为不变。
"""
from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa


# revision identifiers, used by Alembic.
revision: str = "c3d4e5f6a7b8"
down_revision: Union[str, None] = "b2c3d4e5f6a7"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    op.create_table(
        "ai_custom_rules",
        sa.Column("id", sa.Integer(), autoincrement=True, nullable=False),
        sa.Column("rule_id", sa.String(), nullable=False),
        sa.Column("enabled", sa.Boolean(), nullable=False),
        sa.Column("title", sa.String(), nullable=False),
        sa.Column("description", sa.Text(), nullable=False),
        sa.Column("license", sa.String(), nullable=False),
        sa.Column("cwes", sa.JSON(), nullable=True),
        sa.Column("owasp_refs", sa.JSON(), nullable=True),
        sa.Column("asvs_refs", sa.JSON(), nullable=True),
        sa.Column("languages", sa.JSON(), nullable=True),
        sa.Column("severity", sa.String(), nullable=True),
        sa.Column("level", sa.String(), nullable=True),
        sa.Column("source_url", sa.String(), nullable=True),
        sa.Column("updated_at", sa.DateTime(), nullable=False),
        sa.Column("updated_by", sa.String(), nullable=True),
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint("rule_id", name="uq_ai_custom_rule_id"),
    )
    op.create_index(
        "ix_ai_custom_rule_enabled", "ai_custom_rules", ["enabled"],
        unique=False,
    )


def downgrade() -> None:
    op.drop_index("ix_ai_custom_rule_enabled", table_name="ai_custom_rules")
    op.drop_table("ai_custom_rules")
