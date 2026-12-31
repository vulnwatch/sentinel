"""TicketPackageProduct model — one Product occurrence below one package track.

See `docs/data-model.md` (TicketPackageProduct) and
`docs/features/packages/package-model.md` (Data Model, Axis 2: Eligibility,
Package Eligibility > Override Model, Exclusion and Actionability) for the full
specification. This module implements only the persistence record;
eligibility computation, override set and clear, recalculation, release
confirmation, exclusion and restoration, and actionability belong to
`package_service` (and, for the narrow CVSS-chain exception, to
`ticket_mutations`).
"""

from __future__ import annotations

import uuid
from datetime import datetime
from typing import TYPE_CHECKING

from sqlalchemy import (
    Boolean,
    CheckConstraint,
    DateTime,
    ForeignKey,
    Index,
    String,
    UniqueConstraint,
    false,
    func,
    text,
    true,
)
from sqlalchemy.dialects.postgresql import UUID
from sqlalchemy.orm import Mapped, mapped_column, relationship

from app.core.enums import ProductReleaseEvidence
from app.database import Base

if TYPE_CHECKING:
    from app.models.product import Product
    from app.models.ticket_package_track import TicketPackageTrack

_ADVISORY = ProductReleaseEvidence.ADVISORY.value
_TRACK_RELEASE = ProductReleaseEvidence.TRACK_RELEASE.value
_PRODUCT_GA = ProductReleaseEvidence.PRODUCT_GA.value
_CODESTREAM_GA = ProductReleaseEvidence.CODESTREAM_GA.value
_SHIPPED_BUILD = ProductReleaseEvidence.SHIPPED_BUILD.value
_SHIPPED_CHANGELOG = ProductReleaseEvidence.SHIPPED_CHANGELOG.value


class TicketPackageProduct(Base):
    """The eligibility and release confirmation of one Product in one track.

    A Product occurs at most once per track by `(ticket_package_track_id,
    product_id)`, which also covers the `ticket_package_track_id` access
    path; `ix_ticket_package_product_product_id` serves the Product-keyed
    occurrence selections. `eligible` is the effective eligibility (new
    records default to `true`); `is_eligible_override` (default `false`)
    marks a manual eligibility that automatic workflows do not modify.
    `eligibility_override_by_id` and `eligibility_override_at` are the
    override provenance, set exactly when `is_eligible_override` is
    (`chk_ticket_package_product_eligibility_override_provenance`).
    `release_evidence` is Category B (`ProductReleaseEvidence`): the evidence
    with which Product release detection established that the fix reached
    the Product, `NULL` until established. `released_at` is the time of that
    evidence (the advisory issued time or the release request acceptance
    time) and `NULL` for `product_ga`, `codestream_ga`, `shipped_build`,
    and `shipped_changelog`, which have no time;
    `chk_ticket_package_product_release_evidence_coherence` names every
    value, so it enforces this pairing and rejects unknown values.
    `deleted_at` is the direct manual-exclusion marker; current actionability
    and lifecycle phase are derived at read time and never persisted. The
    track and Product FKs use the PostgreSQL default `NO ACTION` (#633
    decision A3): tracks are soft-deleted and Products are retained. The
    User FK of the provenance uses `ON DELETE RESTRICT`: Users are never
    deleted.
    """

    __tablename__ = "ticket_package_product"
    __table_args__ = (
        UniqueConstraint(
            "ticket_package_track_id",
            "product_id",
            name="uq_ticket_package_product_ticket_package_track_id_product_id",
        ),
        # An override always has its provenance, and no provenance exists
        # without one (docs/features/packages/package-model.md, Override
        # Model).
        CheckConstraint(
            "(is_eligible_override = false "
            "AND eligibility_override_by_id IS NULL "
            "AND eligibility_override_at IS NULL) "
            "OR (is_eligible_override = true "
            "AND eligibility_override_by_id IS NOT NULL "
            "AND eligibility_override_at IS NOT NULL)",
            name="chk_ticket_package_product_eligibility_override_provenance",
        ),
        # A release time exists only with evidence that has one
        # (docs/data-model.md, TicketPackageProduct, CHECK constraints). The
        # `IS NOT NULL` guard keeps a NULL `release_evidence` from making the
        # `IN` branch NULL, which a CHECK would accept.
        CheckConstraint(
            "(release_evidence IS NULL AND released_at IS NULL) "
            "OR (release_evidence IS NOT NULL "
            f"AND release_evidence IN ('{_ADVISORY}', '{_TRACK_RELEASE}') "
            "AND released_at IS NOT NULL) "
            "OR (release_evidence IN "
            f"('{_PRODUCT_GA}', '{_CODESTREAM_GA}', '{_SHIPPED_BUILD}', "
            f"'{_SHIPPED_CHANGELOG}') "
            "AND released_at IS NULL)",
            name="chk_ticket_package_product_release_evidence_coherence",
        ),
        # Non-unique, non-partial (docs/data-model.md, TicketPackageProduct,
        # Indexes).
        Index("ix_ticket_package_product_product_id", "product_id"),
    )

    id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True),
        primary_key=True,
        default=uuid.uuid7,
        server_default=text("uuidv7()"),
    )
    ticket_package_track_id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True), ForeignKey("ticket_package_track.id"), nullable=False
    )
    product_id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True), ForeignKey("product.id"), nullable=False
    )
    eligible: Mapped[bool] = mapped_column(
        Boolean, nullable=False, default=True, server_default=true()
    )
    is_eligible_override: Mapped[bool] = mapped_column(
        Boolean, nullable=False, default=False, server_default=false()
    )
    # Not indexed: Users are never deleted and no documented query selects
    # occurrences by it (docs/data-model.md, TicketPackageProduct).
    eligibility_override_by_id: Mapped[uuid.UUID | None] = mapped_column(
        UUID(as_uuid=True), ForeignKey("user.id", ondelete="RESTRICT"), nullable=True
    )
    eligibility_override_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True), nullable=True
    )
    release_evidence: Mapped[str | None] = mapped_column(String(20), nullable=True)
    released_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True), nullable=True
    )
    deleted_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True), nullable=True
    )
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=func.now()
    )
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        nullable=False,
        server_default=func.now(),
        onupdate=func.now(),
    )

    ticket_package_track: Mapped[TicketPackageTrack] = relationship(
        "TicketPackageTrack", back_populates="products"
    )
    product: Mapped[Product] = relationship(
        "Product", back_populates="ticket_package_products"
    )
