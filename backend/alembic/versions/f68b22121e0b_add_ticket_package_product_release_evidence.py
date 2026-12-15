"""add ticket package product release evidence

Adds `TicketPackageProduct.release_evidence` (ProductReleaseEvidence,
`VARCHAR(20)`, nullable, not indexed) with
`chk_ticket_package_product_release_evidence_coherence`, which pairs each
evidence with its `released_at` and rejects unknown values
(docs/data-model.md, TicketPackageProduct, ProductReleaseEvidence Enum;
docs/features/packages/package-model.md, Product Release Confirmation).

Revision ID: f68b22121e0b
Revises: 0abdce960fac
Create Date: 2026-12-14 22:10:00.000000

"""

from __future__ import annotations

from collections.abc import Sequence

import sqlalchemy as sa

from alembic import op

# revision identifiers, used by Alembic.
revision: str = "f68b22121e0b"
down_revision: str | None = "0abdce960fac"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    """Upgrade database schema.

    Every occurrence whose `released_at` is set receives `advisory` before
    the CHECK is added: until this revision Product release detection, and
    the example dataset loader in its place, recorded only advisory evidence.
    No audit event is created, earlier `product_released` events are
    unchanged, and no Ticket is reconciled: `release_evidence IS NOT NULL`
    holds exactly where `released_at IS NOT NULL` held, so no gate result
    changes (docs/features/packages/package-model.md, Product Release
    Confirmation).
    """
    op.add_column(
        "ticket_package_product",
        sa.Column("release_evidence", sa.String(length=20), nullable=True),
    )
    op.execute(
        "UPDATE ticket_package_product SET release_evidence = 'advisory' "
        "WHERE released_at IS NOT NULL"
    )
    op.create_check_constraint(
        "chk_ticket_package_product_release_evidence_coherence",
        "ticket_package_product",
        "(release_evidence IS NULL AND released_at IS NULL) "
        "OR (release_evidence IS NOT NULL "
        "AND release_evidence IN ('advisory', 'track_release') "
        "AND released_at IS NOT NULL) "
        "OR (release_evidence = 'codestream_ga' AND released_at IS NULL)",
    )


def downgrade() -> None:
    """Downgrade database schema.

    Drops the constraint and the column. The previous schema treats
    `released_at IS NULL` as unreleased and cannot represent evidence
    without a time, so an occurrence released by `codestream_ga` evidence
    becomes unreleased; every `released_at` is kept.
    """
    op.drop_constraint(
        "chk_ticket_package_product_release_evidence_coherence",
        "ticket_package_product",
        type_="check",
    )
    op.drop_column("ticket_package_product", "release_evidence")
