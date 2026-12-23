"""The repository views of one selected occurrence.

docs/features/packages/ibs-product-release-detection.md: Track Release
Evidence, Applicability (the Product repositories are the qualified current
and historical update repository names, without tiering) and Product GA
Evidence, Pool Repositories and Pool Builds step 1 (the pool repositories
are the qualified `SUSE:Products:` names, current tier first, each tier in
the order of Repository Traversal).
"""

from __future__ import annotations

import uuid
from typing import Final

import pytest

from app.services.packages.ibs_product_release import ProductReleaseCandidate

pytestmark = pytest.mark.unit

UPDATE: Final = "SUSE:Updates:SLE-Example:15-SP7:x86_64"
HISTORICAL_UPDATE: Final = "SUSE:Updates:SLE-Example:15-SP6:x86_64"
POOL_X86: Final = "SUSE:Products:SLE-Example:15-SP7:x86_64"
POOL_AARCH64: Final = "SUSE:Products:SLE-Example:15-SP7:aarch64"
POOL_SUFFIXLESS: Final = "SUSE:Products:SLE-Example:15-SP7"
HISTORICAL_POOL: Final = "SUSE:Products:SLE-Example:15-SP6:x86_64"


def _candidate(
    current: tuple[str, ...], historical: tuple[str, ...]
) -> ProductReleaseCandidate:
    return ProductReleaseCandidate(
        occurrence_id=uuid.uuid4(),
        ticket_id=uuid.uuid4(),
        package_id=uuid.uuid4(),
        track_id=uuid.uuid4(),
        product_id=uuid.uuid4(),
        cve_id="CVE-2099-0001",
        package_name="fictional-package",
        codestream="SUSE:SLE-Example-15-SP7:Update",
        current_repositories=current,
        historical_repositories=historical,
        multi_track=False,
    )


def test_pool_repositories_put_the_current_tier_before_the_historical_one() -> None:
    """A historical pool follows every current pool, although it sorts
    before them lexically; within a tier, suffixless names come first, then
    `x86_64`, then the other architectures."""
    candidate = _candidate(
        current=(POOL_AARCH64, UPDATE, POOL_X86, POOL_SUFFIXLESS),
        historical=(HISTORICAL_POOL, HISTORICAL_UPDATE),
    )

    assert candidate.pool_repositories == (
        POOL_SUFFIXLESS,
        POOL_X86,
        POOL_AARCH64,
        HISTORICAL_POOL,
    )


def test_pool_repositories_list_a_current_and_historical_name_once() -> None:
    candidate = _candidate(current=(POOL_X86,), historical=(POOL_X86, HISTORICAL_POOL))

    assert candidate.pool_repositories == (POOL_X86, HISTORICAL_POOL)


def test_pool_repositories_drop_unqualified_pool_names() -> None:
    candidate = _candidate(
        current=(f"{POOL_X86}:debug", "SUSE:Products:Ubuntu:24.04:x86_64"),
        historical=("SUSE:Products:SLE-Example:..:x86_64",),
    )

    assert candidate.pool_repositories == ()


def test_product_repositories_are_the_update_repositories_only() -> None:
    """Pool names never take part in the reach of a release."""
    candidate = _candidate(
        current=(UPDATE, POOL_X86), historical=(HISTORICAL_UPDATE, HISTORICAL_POOL)
    )

    assert candidate.product_repositories == frozenset({UPDATE, HISTORICAL_UPDATE})
