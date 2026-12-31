"""Release evidence columns of Product occurrences that tests insert directly.

`tests/conftest.py` (`ticket_package_product_factory`), the gate and
deadline matrices, and every support module or test that inserts a released
`TicketPackageProduct` without `package_service.record_product_release()`
build its release columns with `release_columns()`, so that the row
satisfies `chk_ticket_package_product_release_evidence_coherence`
(`docs/data-model.md`, TicketPackageProduct): `product_ga`,
`codestream_ga`, `shipped_build`, and `shipped_changelog` evidence have no
`released_at`, the other kinds of evidence have one.
"""

from __future__ import annotations

from datetime import datetime
from typing import Any

from app.core.enums import ProductReleaseEvidence

_TIMELESS: frozenset[ProductReleaseEvidence] = frozenset(
    {
        ProductReleaseEvidence.PRODUCT_GA,
        ProductReleaseEvidence.CODESTREAM_GA,
        ProductReleaseEvidence.SHIPPED_BUILD,
        ProductReleaseEvidence.SHIPPED_CHANGELOG,
    }
)
"""The kinds of evidence without a time."""


def release_columns(
    evidence: ProductReleaseEvidence | None, released_at: datetime
) -> dict[str, Any]:
    """`release_evidence` and `released_at` for an occurrence released with
    `evidence` (`None`: not released). `released_at` is used only for
    evidence that has a time."""
    if evidence is None:
        return {"release_evidence": None, "released_at": None}
    return {
        "release_evidence": evidence.value,
        "released_at": None if evidence in _TIMELESS else released_at,
    }
