"""add service_system_profiles.recon column (渗透视角)

Revision ID: 5275abe3020d
Revises: abb9f11d8aa4
Create Date: 2026-07-11 11:00:00.000000

FEAT-029 扩展:系统画像加 recon 维(入口点 / 信任边界 / 注入点候选),给渗透测试
打底。派生自已有 interfaces / findings / outbound(引用 id,不双轨)。nullable=True
兼容扩展前落库的旧行(读为 {});PROMPT_VERSION 一并 bump 到 v2,旧画像会在下次
扫描/重生成时重算并填充本列。
"""
from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa


# revision identifiers, used by Alembic.
revision: str = "5275abe3020d"
down_revision: Union[str, None] = "abb9f11d8aa4"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    op.add_column(
        "service_system_profiles",
        sa.Column("recon", sa.JSON(), nullable=True),
    )


def downgrade() -> None:
    op.drop_column("service_system_profiles", "recon")
