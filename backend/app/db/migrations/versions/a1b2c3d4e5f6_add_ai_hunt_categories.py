"""add ai_hunt_categories table (editable AI scan categories)

Revision ID: a1b2c3d4e5f6
Revises: e1a4c7b9f2d6
Create Date: 2026-07-08 20:00:00.000000

FEAT-017 phase A：把 AI 扫描的 HuntCategory 从代码常量搬成 DB 表,让前端可读、
可增删改、可启停,改动热加载(引擎每扫描读表)。本迁移只建**空表**;builtin
默认类别在启动时由 `seed_builtin_categories()` 幂等按名 seed(见
app/services/engines/ai/category_store.py),既让默认可见可编辑,又不覆盖人工
编辑。空表时引擎回落代码常量,故上线首日行为不变。
"""
from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa


# revision identifiers, used by Alembic.
revision: str = "a1b2c3d4e5f6"
down_revision: Union[str, None] = "e1a4c7b9f2d6"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    op.create_table(
        "ai_hunt_categories",
        sa.Column("id", sa.Integer(), autoincrement=True, nullable=False),
        sa.Column("name", sa.String(), nullable=False),
        sa.Column("enabled", sa.Boolean(), nullable=False),
        sa.Column("is_llm_category", sa.Boolean(), nullable=False),
        sa.Column("system_prompt", sa.Text(), nullable=False),
        sa.Column("user_prompt_template", sa.Text(), nullable=False),
        sa.Column("prompt_version", sa.String(), nullable=False),
        sa.Column("skill_subdomains", sa.JSON(), nullable=True),
        sa.Column("mitre_attack_techniques", sa.JSON(), nullable=True),
        sa.Column("nist_csf_subcategories", sa.JSON(), nullable=True),
        sa.Column("d3fend_techniques", sa.JSON(), nullable=True),
        sa.Column("skill_keywords", sa.JSON(), nullable=True),
        sa.Column("owasp_refs", sa.JSON(), nullable=True),
        sa.Column("cwes", sa.JSON(), nullable=True),
        sa.Column("asvs_chapters", sa.JSON(), nullable=True),
        sa.Column("source", sa.String(), nullable=False),
        sa.Column("sort_order", sa.Integer(), nullable=False),
        sa.Column("updated_at", sa.DateTime(), nullable=False),
        sa.Column("updated_by", sa.String(), nullable=True),
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint("name", name="uq_ai_hunt_category_name"),
    )
    op.create_index(
        "ix_ai_hunt_category_enabled", "ai_hunt_categories", ["enabled"],
        unique=False,
    )


def downgrade() -> None:
    op.drop_index(
        "ix_ai_hunt_category_enabled", table_name="ai_hunt_categories",
    )
    op.drop_table("ai_hunt_categories")
