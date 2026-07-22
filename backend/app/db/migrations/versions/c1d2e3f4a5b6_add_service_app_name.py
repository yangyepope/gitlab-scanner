"""add services.app_name (cross-service Feign target resolution)

Revision ID: c1d2e3f4a5b6
Revises: 5275abe3020d
Create Date: 2026-07-16 00:00:00.000000

FEAT-031:给 `services` 表加 nullable `app_name`,存扫描时从 application.yml 派生的
spring.application.name。用于把 Feign 逻辑目标 id(如 `audit`)映射回 scan 服务名
(如 `audit-investigation`),让 cross_service_links 能连出边。空 = 未扫描过,行为不变。
幂等:列已存在则跳过(与既有 stamp 过的现网库兼容)。
"""
from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa


revision: str = "c1d2e3f4a5b6"
down_revision: Union[str, None] = "5275abe3020d"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    bind = op.get_bind()
    insp = sa.inspect(bind)
    cols = {c["name"] for c in insp.get_columns("services")}
    if "app_name" not in cols:
        op.add_column("services", sa.Column("app_name", sa.String(), nullable=True))


def downgrade() -> None:
    bind = op.get_bind()
    insp = sa.inspect(bind)
    cols = {c["name"] for c in insp.get_columns("services")}
    if "app_name" in cols:
        op.drop_column("services", "app_name")
