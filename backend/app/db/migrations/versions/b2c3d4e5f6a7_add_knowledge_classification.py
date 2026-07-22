"""add classification + human_edited to service_knowledge_docs

Revision ID: b2c3d4e5f6a7
Revises: a1b2c3d4e5f6
Create Date: 2026-07-08 21:00:00.000000

FEAT-018 阶段 C:知识摄取补上「分类」这一维度并开放前端编辑。
- `classification`:ai_context | user_doc | ops_doc(分类器本就算出、过去被丢弃)。
- `human_edited`:人工在控制台改过 → 再摄取不覆盖。
回填:存量行全是被保留喂 AI 的 convention/ai_detected → 一律置 `ai_context`
(保证 AI 上下文与旧版逐字一致);human_edited 置 false。
"""
from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa


# revision identifiers, used by Alembic.
revision: str = "b2c3d4e5f6a7"
down_revision: Union[str, None] = "a1b2c3d4e5f6"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    op.add_column(
        "service_knowledge_docs",
        sa.Column("classification", sa.String(), nullable=True),
    )
    op.add_column(
        "service_knowledge_docs",
        sa.Column(
            "human_edited", sa.Boolean(), nullable=False,
            server_default=sa.false(),
        ),
    )
    # 回填:存量行都是喂 AI 的上下文 → ai_context(与旧行为一致)。
    op.execute(
        "UPDATE service_knowledge_docs "
        "SET classification = 'ai_context' WHERE classification IS NULL"
    )
    # 去掉 server_default,让应用层显式提供(与其它 bool 列一致)。
    with op.batch_alter_table("service_knowledge_docs") as batch:
        batch.alter_column("human_edited", server_default=None)


def downgrade() -> None:
    op.drop_column("service_knowledge_docs", "human_edited")
    op.drop_column("service_knowledge_docs", "classification")
