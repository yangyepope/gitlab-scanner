"""add services.dast_target_url

Revision ID: f2a9c6d4e7b1
Revises: c1d2e3f4a5b6
Create Date: 2026-07-16 12:00:00.000000

DAST 靶子 base URL(FEAT-033 / DISC-005 线二)。主动 DAST 引擎(nuclei/ZAP/...)
要打的、扫描机可达的地址,与 internal_url(集群内部标识,用于跨服务 host 匹配,
未必可达)分开存,避免双轨语义。

可空:存量服务回填 NULL(= 无 DAST 靶子,scope gate 拒绝扫描该服务)。
"""
from alembic import op
import sqlalchemy as sa


revision = "f2a9c6d4e7b1"
down_revision = "c1d2e3f4a5b6"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.add_column(
        "services",
        sa.Column("dast_target_url", sa.String(), nullable=True),
    )


def downgrade() -> None:
    op.drop_column("services", "dast_target_url")
