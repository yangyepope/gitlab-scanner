"""add project_config table (multi-project M3 per-project scan-config)

Revision ID: b8c9d0e1f2a3
Revises: a7b8c9d0e1f2
Create Date: 2026-07-10 10:00:00.000000

FEAT-027 M3:每项目扫描配置覆盖。新增 project_config 表(sparse:一行 =
某项目对某个 scan-config key 的覆盖)。有效值 = 项目覆盖行存在则用它,否则
全局 settings.<key>。可覆盖键仅 verify 开关 / verify 严重度 / AI 并发
(见 project_config_store.PER_PROJECT_KEYS);category/规则/skills/模型保持全局。
无回填 —— 空表即"所有项目都用全局值",行为不变。
"""
from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa


# revision identifiers, used by Alembic.
revision: str = "b8c9d0e1f2a3"
down_revision: Union[str, None] = "a7b8c9d0e1f2"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    op.create_table(
        "project_config",
        sa.Column("id", sa.Integer(), autoincrement=True, nullable=False),
        sa.Column("project", sa.String(), nullable=False),
        sa.Column("key", sa.String(), nullable=False),
        sa.Column("value", sa.JSON(), nullable=True),
        sa.Column("updated_at", sa.DateTime(), nullable=False),
        sa.Column("updated_by", sa.String(), nullable=True),
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint("project", "key", name="uq_project_config"),
    )
    op.create_index(
        "ix_project_config_project", "project_config", ["project"], unique=False,
    )


def downgrade() -> None:
    op.drop_index("ix_project_config_project", table_name="project_config")
    op.drop_table("project_config")
