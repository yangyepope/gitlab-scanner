"""add interface_risk_runs + service_interfaces.extraction_source

Revision ID: a1c7d9e2f4b3
Revises: 82b4f7372cd3
Create Date: 2026-06-26 12:00:00.000000

Two changes for the interface-risk-classification phase + LLM gap-fill:

1. `interface_risk_runs` — per-interface resume marker for the new LLM
   risk-classification phase (mirrors `ai_plan_runs`). Existence of a row
   means "this interface was already classified for (service, sha,
   prompt_version)", so a resumed scan doesn't re-pay LLM cost.

2. `service_interfaces.extraction_source` — "regex" (default, deterministic
   extractor) vs "llm" (gap-fill pass caught a route the regex missed),
   so the UI can flag lower-confidence LLM-derived endpoints.
"""
from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa


# revision identifiers, used by Alembic.
revision: str = 'a1c7d9e2f4b3'
down_revision: Union[str, None] = '82b4f7372cd3'
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    op.create_table(
        'interface_risk_runs',
        sa.Column('id', sa.Integer(), autoincrement=True, nullable=False),
        sa.Column('service_name', sa.String(), nullable=False),
        sa.Column('sha', sa.String(), nullable=False),
        sa.Column('interface_id', sa.Integer(), nullable=False),
        sa.Column('prompt_version', sa.String(), nullable=False),
        sa.Column('finished_at', sa.DateTime(), nullable=False),
        sa.Column('outcome', sa.String(), nullable=False),
        sa.PrimaryKeyConstraint('id'),
        sa.UniqueConstraint(
            'service_name', 'sha', 'interface_id', 'prompt_version',
            name='uq_interface_risk_run_unique',
        ),
    )
    op.create_index(
        'ix_interface_risk_resume',
        'interface_risk_runs', ['service_name', 'sha'], unique=False,
    )

    # New column on the existing table. server_default so existing rows
    # backfill to "regex"; batch mode for SQLite compatibility.
    with op.batch_alter_table("service_interfaces") as batch_op:
        batch_op.add_column(
            sa.Column(
                'extraction_source', sa.String(),
                nullable=False, server_default='regex',
            )
        )


def downgrade() -> None:
    with op.batch_alter_table("service_interfaces") as batch_op:
        batch_op.drop_column('extraction_source')
    op.drop_index(
        'ix_interface_risk_resume', table_name='interface_risk_runs',
    )
    op.drop_table('interface_risk_runs')
