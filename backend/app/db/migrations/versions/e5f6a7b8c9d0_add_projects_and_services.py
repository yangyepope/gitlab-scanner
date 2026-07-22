"""add projects + services tables (multi-project M1)

Revision ID: e5f6a7b8c9d0
Revises: d4e5f6a7b8c9
Create Date: 2026-07-08 23:30:00.000000

FEAT-024 M1:多项目基石。建 projects + services 两表、seed `default` 项目。
服务改为 DB 管理(启动时 manifest YAML 首次导入到 default,运行时 manifest 从
DB 组装)。空 services 表 = 回落 YAML/空,行为不变。
"""
from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa


# revision identifiers, used by Alembic.
revision: str = "e5f6a7b8c9d0"
down_revision: Union[str, None] = "d4e5f6a7b8c9"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    op.create_table(
        "projects",
        sa.Column("id", sa.Integer(), autoincrement=True, nullable=False),
        sa.Column("key", sa.String(), nullable=False),
        sa.Column("name", sa.String(), nullable=False),
        sa.Column("enabled", sa.Boolean(), nullable=False),
        sa.Column("created_at", sa.DateTime(), nullable=False),
        sa.Column("created_by", sa.String(), nullable=True),
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint("key", name="uq_project_key"),
    )
    op.create_table(
        "services",
        sa.Column("id", sa.Integer(), autoincrement=True, nullable=False),
        sa.Column("project", sa.String(), nullable=False),
        sa.Column("group_name", sa.String(), nullable=False),
        sa.Column("name", sa.String(), nullable=False),
        sa.Column("repo_url", sa.String(), nullable=False),
        sa.Column("ref", sa.String(), nullable=False),
        sa.Column("path_in_repo", sa.String(), nullable=False),
        sa.Column("language", sa.JSON(), nullable=True),
        sa.Column("framework", sa.String(), nullable=True),
        sa.Column("service_type", sa.String(), nullable=False),
        sa.Column("internal_url", sa.String(), nullable=True),
        sa.Column("enabled", sa.Boolean(), nullable=False),
        sa.Column("created_at", sa.DateTime(), nullable=False),
        sa.Column("updated_at", sa.DateTime(), nullable=False),
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint("project", "name", name="uq_service_project_name"),
    )
    op.create_index("ix_service_project", "services", ["project"], unique=False)
    op.create_index("ix_service_repo", "services", ["repo_url"], unique=False)

    # Seed the `default` project (idempotent-ish: table is fresh here).
    op.execute(
        "INSERT INTO projects (key, name, enabled, created_at) "
        "VALUES ('default', 'Default', true, CURRENT_TIMESTAMP)"
    )


def downgrade() -> None:
    op.drop_index("ix_service_repo", table_name="services")
    op.drop_index("ix_service_project", table_name="services")
    op.drop_table("services")
    op.drop_table("projects")
