"""add finding_groups + FK on findings.finding_group_id

Revision ID: 82b4f7372cd3
Revises: f16175450d66
Create Date: 2026-06-15 16:30:00.000000

Implements ADR-0016 §3. The `findings.finding_group_id` column already
existed (added in revision 0041b0f4a292 with no FK); this migration
creates the `finding_groups` table and adds an FK + SET NULL behavior
to that pre-existing column.
"""
from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa


# revision identifiers, used by Alembic.
revision: str = '82b4f7372cd3'
down_revision: Union[str, None] = 'f16175450d66'
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    op.create_table(
        'finding_groups',
        sa.Column('id', sa.Integer(), autoincrement=True, nullable=False),
        sa.Column('service_name', sa.String(), nullable=False),
        sa.Column('signature', sa.String(), nullable=False),
        sa.Column('member_count', sa.Integer(), nullable=False),
        sa.Column('cross_type', sa.Boolean(), nullable=False),
        sa.Column('confidence', sa.String(), nullable=False),
        sa.Column('evidence', sa.JSON(), nullable=True),
        sa.Column('created_at', sa.DateTime(), nullable=False),
        sa.Column('updated_at', sa.DateTime(), nullable=False),
        sa.PrimaryKeyConstraint('id'),
    )
    op.create_index(
        'ix_finding_groups_service',
        'finding_groups', ['service_name'], unique=False,
    )
    op.create_index(
        'ix_finding_groups_signature',
        'finding_groups', ['service_name', 'signature'], unique=False,
    )

    # Add the FK on findings.finding_group_id (column already exists).
    # Batch mode for SQLite compatibility (no in-place ALTER FK).
    with op.batch_alter_table("findings") as batch_op:
        batch_op.create_foreign_key(
            "fk_findings_finding_group_id",
            "finding_groups",
            ["finding_group_id"], ["id"],
            ondelete="SET NULL",
        )


def downgrade() -> None:
    with op.batch_alter_table("findings") as batch_op:
        batch_op.drop_constraint(
            "fk_findings_finding_group_id", type_="foreignkey",
        )
    op.drop_index(
        'ix_finding_groups_signature', table_name='finding_groups',
    )
    op.drop_index('ix_finding_groups_service', table_name='finding_groups')
    op.drop_table('finding_groups')
