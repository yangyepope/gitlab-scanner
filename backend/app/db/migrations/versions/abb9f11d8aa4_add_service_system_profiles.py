"""add service_system_profiles table (系统画像 / system profile)

Revision ID: abb9f11d8aa4
Revises: b8c9d0e1f2a3
Create Date: 2026-07-11 10:00:00.000000

FEAT 系统画像:被扫描目标系统的系统级画像层。一表聚合四维——框架 / 技术流程 /
暴露面 / 风险点。暴露面引用 service_interfaces、风险引用 findings(存 id,不复制),
框架与技术流程为新派生数据。一行 per (project, service_name, sha),行本身即 resume
标记。空表 = 行为不变(扫描阶段与 admin 端点在无行时优雅返回)。
"""
from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa


# revision identifiers, used by Alembic.
revision: str = "abb9f11d8aa4"
down_revision: Union[str, None] = "b8c9d0e1f2a3"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    op.create_table(
        "service_system_profiles",
        sa.Column("id", sa.Integer(), autoincrement=True, nullable=False),
        sa.Column("service_name", sa.String(), nullable=False),
        sa.Column("project", sa.String(), nullable=False),
        sa.Column("sha", sa.String(), nullable=False),
        sa.Column("framework", sa.JSON(), nullable=False),
        sa.Column("surface", sa.JSON(), nullable=False),
        sa.Column("flow", sa.JSON(), nullable=False),
        sa.Column("risks", sa.JSON(), nullable=False),
        sa.Column("narrative", sa.Text(), nullable=True),
        sa.Column("generator_version", sa.String(), nullable=False),
        sa.Column("model", sa.String(), nullable=True),
        sa.Column("input_tokens", sa.Integer(), nullable=True),
        sa.Column("output_tokens", sa.Integer(), nullable=True),
        sa.Column("generated_at", sa.DateTime(), nullable=False),
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint(
            "project", "service_name", "sha", name="uq_system_profile",
        ),
    )
    op.create_index(
        "ix_system_profile_service_sha",
        "service_system_profiles",
        ["service_name", "sha"],
        unique=False,
    )
    op.create_index(
        "ix_service_system_profiles_project",
        "service_system_profiles",
        ["project"],
        unique=False,
    )


def downgrade() -> None:
    op.drop_index(
        "ix_service_system_profiles_project",
        table_name="service_system_profiles",
    )
    op.drop_index(
        "ix_system_profile_service_sha",
        table_name="service_system_profiles",
    )
    op.drop_table("service_system_profiles")
