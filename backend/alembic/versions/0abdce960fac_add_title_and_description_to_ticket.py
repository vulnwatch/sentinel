"""add title and description to ticket

Revision ID: 0abdce960fac
Revises: 68d13447760b
Create Date: 2026-11-30 18:07:34.093096

"""

from __future__ import annotations

from collections.abc import Sequence

import sqlalchemy as sa

from alembic import op

# revision identifiers, used by Alembic.
revision: str = "0abdce960fac"
down_revision: str | None = "68d13447760b"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    """Upgrade database schema.

    See `docs/data-model.md` (Ticket) and `docs/features/tickets/tickets.md`
    (Title and Description) for the full contract. Adds the Ticket's own
    title as a nullable `VARCHAR(256)` and description as a nullable
    `VARCHAR(4096)`, without a default, index, or CHECK constraint: the
    writing service validates the values, and every existing Ticket has no
    text of its own.
    """
    op.add_column(
        "ticket",
        sa.Column("title", sa.String(length=256), nullable=True),
    )
    op.add_column(
        "ticket",
        sa.Column("description", sa.String(length=4096), nullable=True),
    )


def downgrade() -> None:
    """Downgrade database schema.

    Drops the Ticket's own title and description; the previous schema
    cannot represent them.
    """
    op.drop_column("ticket", "description")
    op.drop_column("ticket", "title")
