"""add shipped_changelog release evidence

Replaces `chk_ticket_package_product_release_evidence_coherence` so that it
accepts `shipped_changelog` evidence, which has no time, beside `product_ga`,
`codestream_ga`, and `shipped_build` (docs/data-model.md,
TicketPackageProduct, ProductReleaseEvidence Enum;
docs/features/packages/package-model.md, Product Release Confirmation).

Revision ID: 1d9c1c73a079
Revises: 2e5446fafab5
Create Date: 2026-12-31 10:00:00.000000

"""

from __future__ import annotations

from collections.abc import Sequence

from alembic import op

# revision identifiers, used by Alembic.
revision: str = "1d9c1c73a079"
down_revision: str | None = "2e5446fafab5"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

_CONSTRAINT = "chk_ticket_package_product_release_evidence_coherence"
_TABLE = "ticket_package_product"


def upgrade() -> None:
    """Upgrade database schema.

    Replaces only the coherence CHECK; no row changes. No audit event is
    created and no Ticket is reconciled (docs/features/packages/
    package-model.md, Product Release Confirmation).
    """
    op.drop_constraint(_CONSTRAINT, _TABLE, type_="check")
    op.create_check_constraint(
        _CONSTRAINT,
        _TABLE,
        "(release_evidence IS NULL AND released_at IS NULL) "
        "OR (release_evidence IS NOT NULL "
        "AND release_evidence IN ('advisory', 'track_release') "
        "AND released_at IS NOT NULL) "
        "OR (release_evidence IN ('product_ga', 'codestream_ga', 'shipped_build', "
        "'shipped_changelog') "
        "AND released_at IS NULL)",
    )


def downgrade() -> None:
    """Downgrade database schema.

    Clears `shipped_changelog` evidence, then restores the previous CHECK,
    which cannot represent it: every occurrence released by
    `shipped_changelog` evidence becomes unreleased (its `released_at` is
    already `NULL`), every other occurrence is unchanged, and no
    `product_released` event changes. The downgrade exists for development
    only (docs/conventions.md, Enum Storage Strategy, migration
    reversibility note).
    """
    op.execute(
        "UPDATE ticket_package_product SET release_evidence = NULL "
        "WHERE release_evidence = 'shipped_changelog'"
    )
    op.drop_constraint(_CONSTRAINT, _TABLE, type_="check")
    op.create_check_constraint(
        _CONSTRAINT,
        _TABLE,
        "(release_evidence IS NULL AND released_at IS NULL) "
        "OR (release_evidence IS NOT NULL "
        "AND release_evidence IN ('advisory', 'track_release') "
        "AND released_at IS NOT NULL) "
        "OR (release_evidence IN ('product_ga', 'codestream_ga', 'shipped_build') "
        "AND released_at IS NULL)",
    )
