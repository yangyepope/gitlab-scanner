"""add interface_id to findings

Revision ID: e8a79a07a5e7
Revises: 0041b0f4a292
Create Date: 2026-06-15 11:27:59.145696

"""
from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa


# revision identifiers, used by Alembic.
revision: str = 'e8a79a07a5e7'
down_revision: Union[str, None] = '0041b0f4a292'
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    # Use batch_alter_table so SQLite (which can't ALTER FKs in place)
    # rebuilds the table via copy-and-move. Postgres handles ALTER fine
    # but batch mode is a no-op there.
    with op.batch_alter_table("findings") as batch_op:
        batch_op.add_column(
            sa.Column("interface_id", sa.Integer(), nullable=True)
        )
        batch_op.create_foreign_key(
            "fk_findings_interface_id",
            "service_interfaces",
            ["interface_id"], ["id"],
            ondelete="SET NULL",
        )
    op.create_index(
        "ix_findings_interface", "findings", ["interface_id"], unique=False
    )


def downgrade() -> None:
    op.drop_index("ix_findings_interface", table_name="findings")
    with op.batch_alter_table("findings") as batch_op:
        batch_op.drop_constraint("fk_findings_interface_id", type_="foreignkey")
        batch_op.drop_column("interface_id")
