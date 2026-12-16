"""add product_ga release evidence

Replaces `chk_ticket_package_product_release_evidence_coherence` so that it
accepts `product_ga` evidence, which has no time, beside `codestream_ga`
(docs/data-model.md, TicketPackageProduct, ProductReleaseEvidence Enum;
docs/features/packages/package-model.md, Product Release Confirmation).

Revision ID: 69d323aea3d6
Revises: f68b22121e0b
Create Date: 2026-12-16 17:27:29.804231

"""

from __future__ import annotations

from collections.abc import Sequence

from alembic import op

# revision identifiers, used by Alembic.
revision: str = "69d323aea3d6"
down_revision: str | None = "f68b22121e0b"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

_CONSTRAINT = "chk_ticket_package_product_release_evidence_coherence"
_TABLE = "ticket_package_product"


def upgrade() -> None:
    """Upgrade database schema.

    Replaces only the coherence CHECK; no row changes. No audit event is
    created and no Ticket is reconciled: evidence recorded before
    `product_ga` existed keeps its value and is never reclassified, because
    recorded evidence is irreversible (docs/features/packages/package-model.md,
    Product Release Confirmation).
    """
    op.drop_constraint(_CONSTRAINT, _TABLE, type_="check")
    op.create_check_constraint(
        _CONSTRAINT,
        _TABLE,
        "(release_evidence IS NULL AND released_at IS NULL) "
        "OR (release_evidence IS NOT NULL "
        "AND release_evidence IN ('advisory', 'track_release') "
        "AND released_at IS NOT NULL) "
        "OR (release_evidence IN ('product_ga', 'codestream_ga') "
        "AND released_at IS NULL)",
    )


def downgrade() -> None:
    """Downgrade database schema.

    Clears `product_ga` evidence, then restores the previous CHECK, which
    cannot represent it: every occurrence released by `product_ga` evidence
    becomes unreleased (its `released_at` is already `NULL`), every other
    occurrence is unchanged, and no `product_released` event changes. The
    downgrade exists for development only (docs/conventions.md, Enum
    Storage Strategy, migration reversibility note).
    """
    op.execute(
        "UPDATE ticket_package_product SET release_evidence = NULL "
        "WHERE release_evidence = 'product_ga'"
    )
    op.drop_constraint(_CONSTRAINT, _TABLE, type_="check")
    op.create_check_constraint(
        _CONSTRAINT,
        _TABLE,
        "(release_evidence IS NULL AND released_at IS NULL) "
        "OR (release_evidence IS NOT NULL "
        "AND release_evidence IN ('advisory', 'track_release') "
        "AND released_at IS NOT NULL) "
        "OR (release_evidence = 'codestream_ga' AND released_at IS NULL)",
    )
