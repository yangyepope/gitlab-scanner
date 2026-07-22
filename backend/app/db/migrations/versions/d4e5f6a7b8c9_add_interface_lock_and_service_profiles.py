"""add interface human_locked + service_profiles table

Revision ID: d4e5f6a7b8c9
Revises: c3d4e5f6a7b8
Create Date: 2026-07-08 23:00:00.000000

FEAT-022 阶段 D:项目理解可编辑。
- service_interfaces.human_locked:人工改过接口业务画像 → 风险分级不再覆盖。
- service_profiles:服务级人工业务描述(manifest 无此字段、接口级是 AI 填的),
  并入 build_ai_context 供 AI 扫描/分级参考。
空表 / 默认 false = 行为不变。
"""
from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa


# revision identifiers, used by Alembic.
revision: str = "d4e5f6a7b8c9"
down_revision: Union[str, None] = "c3d4e5f6a7b8"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    op.add_column(
        "service_interfaces",
        sa.Column(
            "human_locked", sa.Boolean(), nullable=False,
            server_default=sa.false(),
        ),
    )
    with op.batch_alter_table("service_interfaces") as batch:
        batch.alter_column("human_locked", server_default=None)

    op.create_table(
        "service_profiles",
        sa.Column("id", sa.Integer(), autoincrement=True, nullable=False),
        sa.Column("service_name", sa.String(), nullable=False),
        sa.Column("business_summary", sa.Text(), nullable=True),
        sa.Column("description", sa.Text(), nullable=True),
        sa.Column("updated_at", sa.DateTime(), nullable=False),
        sa.Column("updated_by", sa.String(), nullable=True),
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint("service_name", name="uq_service_profile_name"),
    )


def downgrade() -> None:
    op.drop_table("service_profiles")
    op.drop_column("service_interfaces", "human_locked")
