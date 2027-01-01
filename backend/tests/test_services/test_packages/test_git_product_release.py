"""Tests for the Git Product release reconciliation boundary
(backend/app/services/packages/git_product_release.py): candidate selection
and the boundary's stages, outcomes, transactions, races, audit, and logs.

Owning specifications:

- docs/features/packages/git-product-release-detection.md (Scope; Release
  Evidence; Product Repositories; Advisory Evidence; Shipped Build
  Evidence; Shipped Changelog Evidence; Reconciliation Boundary and its
  Local Mutation and Concurrency; Irreversibility, Audit, and
  Observability; Testing Requirements 1 and 4 to 8, and 11).
- docs/features/packages/package-model.md (Workflow Applicability and
  Convergence: strict workflow applicability; active Tickets only).
- docs/features/packages/package-service.md (`record_product_release()`;
  Architectural Test Requirement: Product release composition).
- docs/features/platform/testing-strategy.md (Audit Trail Testing;
  Concurrency Testing; Ticket Convergence Publication Handoff, "Git Product
  release-detection units").

Selection tests run on the rolled back `db_session`; every boundary test
commits through its own unit sessions, so it seeds a `ReleaseWorld` whose
rows are deleted explicitly at teardown. The boundary's module-level
`async_session_factory` is replaced by `UnitSessions` over
`real_session_factory`, `task_publication.publish_task` by a recorder, and
the repositories are served by `ProductServer` under the fictional
`TEST_BASE_URL`, so no test reaches a broker or the network. The package
service's evaluation date is pinned to `EVAL`. Unless a test states
otherwise, a Ticket is an `Analysis` Ticket with its own CVE and every
occurrence sits below an `ANALYSIS`/`PENDING` Git track of `example`.
"""

from __future__ import annotations

import asyncio
import re
import uuid
from collections.abc import AsyncIterator, Awaitable, Callable
from datetime import UTC, datetime
from typing import Any, Final, Literal

import httpx
import pytest
from celery.exceptions import OperationalError as KombuOperationalError
from celery.exceptions import SoftTimeLimitExceeded
from sqlalchemy import insert, select, update
from sqlalchemy.exc import OperationalError
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker
from sqlalchemy.orm import Session
from structlog.testing import capture_logs

from app.core.enums import (
    PackageStatus,
    ProductReleaseEvidence,
    TicketStatus,
    WorkflowType,
)
from app.models.product import Product
from app.models.ticket import Ticket
from app.models.ticket_package import TicketPackage
from app.models.ticket_package_product import TicketPackageProduct
from app.models.ticket_package_track import TicketPackageTrack
from app.services import package_service, task_publication
from app.services.packages.git_product_release import (
    GitProductReleaseCandidate,
    GitProductReleaseSummary,
    load_git_product_release_candidates,
    reconcile_git_product_releases,
)
from app.services.packages.git_product_release_evidence import SiblingProduct
from tests.support.database import assert_lock_wait
from tests.support.git_product_release import (
    BCI,
    FETCHER,
    GIT_REFERENCE,
    IBS_REFERENCE,
    ISSUED,
    MICRO,
    OCCURRENCE_FAILED,
    OTHER_GIT_REFERENCE,
    OTHER_PACKAGE,
    PACKAGE,
    REPOSITORY_FAILED,
    RUN_COMPLETED,
    SERVER,
    SERVER_AARCH64,
    SERVER_HISTORICAL,
    SERVER_UPDATES,
    Outcomes,
    ProductServer,
    build,
    changelog_event,
    fixes,
    install_units,
    occurrence_failed,
    occurrence_stale,
    released_event,
    repository_failed,
    repository_path,
    run_completed,
    security,
    selected,
    ships,
    updates,
)
from tests.support.ibs_download import TEST_BASE_URL, xml_response
from tests.support.ibs_product_release import (
    Occurrence,
    Publish,
    ReleaseWorld,
    Seed,
    UnitSessions,
    events_of,
    logged,
    publication_failed,
    published,
    register_after_release,
    release_evidence,
    released_at,
    ticket_status,
)
from tests.support.suse_cvss_races import SessionStatementRecorder
from tests.support.ticket_mutations import (
    EVAL,
    EventRow,
    ignore_reason_for,
    status_event,
)

pytestmark = pytest.mark.integration

Factory = Callable[[], Awaitable[AsyncSession]]

ISSUED_AT: Final = datetime.fromtimestamp(ISSUED, UTC)
ISSUED_Z: Final = "2024-05-30T11:34:14Z"
ADVISORY_ID: Final = "SUSE-FLES-16.0-1"
WAIT: Final = 5
"""Upper bound, in seconds, of every wait that is expected to finish."""
_BEYOND_PARAMETER_LIMIT: Final = 32_768
"""One more than the 32,767 bind parameters that asyncpg accepts in one
statement."""
TICKET_LOCK: Final = re.compile(r"\bFROM ticket\b.*FOR UPDATE\s*$", re.DOTALL)


@pytest.fixture(autouse=True)
def clock(monkeypatch: pytest.MonkeyPatch) -> None:
    """Pin the package service's one UTC evaluation date to `EVAL`."""
    monkeypatch.setattr(package_service, "_utc_today", lambda: EVAL)


@pytest.fixture(autouse=True)
def publication(monkeypatch: pytest.MonkeyPatch) -> Publish:
    """Substitute the broker publication call: no test reaches a broker."""
    recorder = Publish()
    monkeypatch.setattr(task_publication, "publish_task", recorder)
    return recorder


@pytest.fixture(autouse=True)
def units(
    real_session_factory: async_sessionmaker[AsyncSession],
    monkeypatch: pytest.MonkeyPatch,
) -> UnitSessions:
    return install_units(monkeypatch, real_session_factory)


@pytest.fixture
async def world(db_session_factory: Factory) -> AsyncIterator[ReleaseWorld]:
    created = ReleaseWorld(db_session_factory, await db_session_factory())
    try:
        yield created
    finally:
        await created.cleanup()


async def _git(
    seed: Seed,
    ticket: Ticket,
    product: Product,
    *,
    reference: str = GIT_REFERENCE,
    **kwargs: Any,
) -> Occurrence:
    return await seed.occurrence(
        ticket, product, workflow=WorkflowType.GIT, reference=reference, **kwargs
    )


async def _candidates(
    world: ReleaseWorld, *occurrences: Occurrence
) -> list[GitProductReleaseCandidate]:
    session = await world.open_session()
    found = await selected(session, *occurrences)
    await session.rollback()
    return found


async def _reconcile(
    world: ReleaseWorld,
    server: ProductServer,
    *occurrences: Occurrence,
    hook: Outcomes | None = None,
    client: httpx.AsyncClient | None = None,
    candidates: list[GitProductReleaseCandidate] | None = None,
) -> GitProductReleaseSummary:
    if candidates is None:
        candidates = await _candidates(world, *occurrences)
    async with client or server.client() as http:
        return await reconcile_git_product_releases(
            candidates,
            client=http,
            fetcher_name=FETCHER,
            on_outcome=hook,
            base_url=TEST_BASE_URL,
        )


def _summary(
    selected: int = 0, updated: int = 0, no_op: int = 0, failed: int = 0
) -> GitProductReleaseSummary:
    return GitProductReleaseSummary(
        selected=selected, updated=updated, no_op=no_op, failed=failed
    )


async def _shipped_world(
    world: ReleaseWorld, **ticket: Any
) -> tuple[Occurrence, Occurrence, ProductServer]:
    """A Server occurrence whose repository holds a matching advisory and a
    BCI occurrence below the same track whose repository ships its build."""
    track_status = ticket.pop("track_status", PackageStatus.ANALYSIS)
    seed = Seed(world.session, world)
    owner = await seed.ticket(**ticket)
    server_product = await seed.product(current=[SERVER])
    bci_product = await seed.product(current=[BCI])
    server = await _git(seed, owner, server_product, track_status=track_status)
    bci = await _git(seed, owner, bci_product, track_status=track_status)
    await seed.commit()
    assert server.cve_id is not None
    repositories = ProductServer()
    repositories.add(
        SERVER,
        updateinfo=updates(security(ADVISORY_ID, server.cve_id)),
        primary=ships(build()),
    )
    repositories.add(BCI, primary=ships(build()))
    return server, bci, repositories


# ---------------------------------------------------------------------------
# Selection (Testing Requirement 1)
# ---------------------------------------------------------------------------


class TestSelection:
    async def test_only_active_tickets_are_selected(
        self, db_session: AsyncSession
    ) -> None:
        seed = Seed(db_session)
        by_status = {}
        for status in TicketStatus:
            ticket = await seed.ticket(status)
            by_status[status] = await _git(seed, ticket, await seed.product())

        found = await selected(db_session, *by_status.values())

        active = (TicketStatus.NEW, TicketStatus.ANALYSIS, TicketStatus.ANALYZED)
        assert [c.occurrence_id for c in found] == sorted(
            by_status[status].id for status in active
        )
        for status in (
            TicketStatus.RESOLVED,
            TicketStatus.IGNORED,
            TicketStatus.DUPLICATED,
        ):
            assert (
                await load_git_product_release_candidates(
                    db_session, ticket_id=by_status[status].ticket_id
                )
                == []
            )

    async def test_ticket_without_cve_and_released_occurrence_are_excluded(
        self, db_session: AsyncSession
    ) -> None:
        seed = Seed(db_session)
        cveless = await _git(
            seed, await seed.ticket(with_cve=False), await seed.product()
        )
        released = await _git(
            seed,
            await seed.ticket(),
            await seed.product(),
            release_evidence=ProductReleaseEvidence.SHIPPED_BUILD,
        )

        assert await selected(db_session, cveless, released) == []

    @pytest.mark.parametrize(
        "kwargs",
        [
            pytest.param({"excluded": "package"}, id="excluded-package"),
            pytest.param({"excluded": "track"}, id="excluded-track"),
            pytest.param({"excluded": "product"}, id="excluded-product"),
            pytest.param({"eligible": False}, id="ineligible"),
            pytest.param({"track_status": PackageStatus.FIXED}, id="final-track"),
            pytest.param({"track_status": PackageStatus.NOT_AFFECTED}, id="final"),
        ],
    )
    async def test_exclusion_eligibility_and_final_tracks_do_not_narrow(
        self, db_session: AsyncSession, kwargs: dict[str, Any]
    ) -> None:
        seed = Seed(db_session)
        occurrence = await _git(
            seed, await seed.ticket(), await seed.product(), **kwargs
        )

        assert [c.occurrence_id for c in await selected(db_session, occurrence)] == [
            occurrence.id
        ]

    async def test_eol_product_is_selected(self, db_session: AsyncSession) -> None:
        seed = Seed(db_session)
        product = await seed.product(general_support_end_date=EVAL.replace(year=2000))
        occurrence = await _git(seed, await seed.ticket(), product)

        assert len(await selected(db_session, occurrence)) == 1

    async def test_ibs_occurrence_is_excluded_also_beside_a_git_one(
        self, db_session: AsyncSession
    ) -> None:
        seed = Seed(db_session)
        ticket = await seed.ticket()
        product = await seed.product()
        ibs = await seed.occurrence(ticket, product, reference=IBS_REFERENCE)
        git = await _git(seed, ticket, product)

        found = await selected(db_session, ibs, git)

        assert [c.occurrence_id for c in found] == [git.id]

    async def test_candidate_snapshot_with_siblings_and_tiers(
        self, db_session: AsyncSession
    ) -> None:
        """The sibling Products are every Product below the track, also an
        excluded or released one; repositories are qualified and ordered
        current first, then historical."""
        seed = Seed(db_session)
        ticket = await seed.ticket()
        own = await seed.product(
            current=[SERVER_AARCH64, SERVER, SERVER_UPDATES, "SUSE:Products:X:src"],
            historical=[SERVER_HISTORICAL],
        )
        excluded = await seed.product(current=[MICRO])
        released = await seed.product(current=[BCI])
        unrelated = await seed.product(current=["SUSE:Products:Other:1:x86_64"])
        occurrence = await _git(seed, ticket, own)
        await _git(seed, ticket, excluded, excluded="product")
        await _git(
            seed,
            ticket,
            released,
            release_evidence=ProductReleaseEvidence.ADVISORY,
            released_at=ISSUED_AT,
        )
        await _git(seed, ticket, unrelated, reference=OTHER_GIT_REFERENCE)

        (candidate,) = [
            c
            for c in await load_git_product_release_candidates(
                db_session, ticket_id=ticket.id
            )
            if c.occurrence_id == occurrence.id
        ]

        own_repositories = (SERVER, SERVER_UPDATES, SERVER_AARCH64, SERVER_HISTORICAL)
        assert candidate.ticket_id == ticket.id
        assert candidate.package_id == occurrence.package_id
        assert candidate.track_id == occurrence.track_id
        assert candidate.product_id == own.id
        assert candidate.product_cpe == own.cpe
        assert candidate.cve_id == occurrence.cve_id
        assert candidate.package_name == PACKAGE
        assert candidate.repositories == own_repositories
        assert candidate.siblings == tuple(
            sorted(
                (
                    SiblingProduct(own.cpe, own_repositories),
                    SiblingProduct(excluded.cpe, (MICRO,)),
                    SiblingProduct(released.cpe, (BCI,)),
                ),
                key=lambda sibling: sibling.cpe,
            )
        )

    async def test_more_tracks_than_one_statement_binds_are_enumerated(
        self, db_session: AsyncSession
    ) -> None:
        """Regression (#1585): the sibling query binds the selected
        packages as one parameter, so a selection of more Git tracks, each
        of its own package, than one statement may bind enumerates every
        candidate with its siblings and tiers, periodically and for the
        Ticket."""
        seed = Seed(db_session)
        ticket = await seed.ticket()
        own = await seed.product(current=[SERVER], historical=[SERVER_HISTORICAL])
        released = await seed.product(current=[BCI])
        first = await _git(seed, ticket, own)
        await _git(
            seed,
            ticket,
            released,
            release_evidence=ProductReleaseEvidence.ADVISORY,
            released_at=ISSUED_AT,
        )
        package_ids = [uuid.uuid7() for _ in range(_BEYOND_PARAMETER_LIMIT)]
        track_ids = [uuid.uuid7() for _ in range(_BEYOND_PARAMETER_LIMIT)]
        await db_session.execute(
            insert(TicketPackage),
            [
                {
                    "id": package_id,
                    "ticket_id": ticket.id,
                    "package_name": f"fictional-package-{index}",
                }
                for index, package_id in enumerate(package_ids)
            ],
        )
        await db_session.execute(
            insert(TicketPackageTrack),
            [
                {
                    "id": track_id,
                    "ticket_package_id": package_id,
                    "workflow_type": WorkflowType.GIT.value,
                    "reference": GIT_REFERENCE,
                }
                for package_id, track_id in zip(package_ids, track_ids, strict=True)
            ],
        )
        await db_session.execute(
            insert(TicketPackageProduct),
            [
                {"ticket_package_track_id": track_id, "product_id": own.id}
                for track_id in track_ids
            ],
        )

        periodic = await load_git_product_release_candidates(db_session)
        of_ticket = await load_git_product_release_candidates(
            db_session, ticket_id=ticket.id
        )

        assert of_ticket == periodic
        assert len(periodic) == _BEYOND_PARAMETER_LIMIT + 1
        assert {c.track_id for c in periodic} == {first.track_id, *track_ids}
        own_repositories = (SERVER, SERVER_HISTORICAL)
        alone = (SiblingProduct(own.cpe, own_repositories),)
        for candidate in periodic:
            assert candidate.ticket_id == ticket.id
            assert candidate.product_id == own.id
            assert candidate.repositories == own_repositories
            assert candidate.siblings == (
                tuple(
                    sorted(
                        (*alone, SiblingProduct(released.cpe, (BCI,))),
                        key=lambda sibling: sibling.cpe,
                    )
                )
                if candidate.track_id == first.track_id
                else alone
            )


# ---------------------------------------------------------------------------
# Sibling Products of covering tracks (Testing Requirements 1 and 5)
# ---------------------------------------------------------------------------

KERNEL_REFERENCE: Final = "SUSE:FLFO:Kernel:1.0"
MICRO_60: Final = "SUSE:Products:FLES-Micro:6.0:x86_64"
MICRO_61: Final = "SUSE:Products:FLES-Micro:6.1:x86_64"


def _sibling_cpes(
    candidates: list[GitProductReleaseCandidate], occurrence: Occurrence
) -> list[str]:
    (candidate,) = [c for c in candidates if c.occurrence_id == occurrence.id]
    return [sibling.cpe for sibling in candidate.siblings]


class TestCoveringTracks:
    async def test_proper_superset_adds_its_products(
        self, db_session: AsyncSession
    ) -> None:
        """A Git track of the same package whose Products contain all of
        the track's covers it; its Products, with their repositories,
        become sibling Products of the covered track's occurrences."""
        seed = Seed(db_session)
        ticket = await seed.ticket()
        micro_61 = await seed.product(current=[MICRO_61])
        micro_60 = await seed.product(current=[MICRO_60])
        covered = await _git(seed, ticket, micro_61)
        covering = await _git(seed, ticket, micro_61, reference=KERNEL_REFERENCE)
        other = await _git(seed, ticket, micro_60, reference=KERNEL_REFERENCE)

        found = await selected(db_session, covered, covering, other)

        both = sorted([micro_61.cpe, micro_60.cpe])
        assert _sibling_cpes(found, covered) == both
        assert _sibling_cpes(found, covering) == both
        (candidate,) = [c for c in found if c.occurrence_id == covered.id]
        assert candidate.repositories == (MICRO_61,)
        assert set(candidate.siblings) == {
            SiblingProduct(micro_61.cpe, (MICRO_61,)),
            SiblingProduct(micro_60.cpe, (MICRO_60,)),
        }

    async def test_released_covering_track_still_covers(
        self, db_session: AsyncSession
    ) -> None:
        """Every occurrence of the covering track already has release
        evidence, so none of them is selected; its Products are still
        sibling Products of the covered track (the state of #1590)."""
        seed = Seed(db_session)
        ticket = await seed.ticket()
        micro_61 = await seed.product(current=[MICRO_61])
        micro_60 = await seed.product(current=[MICRO_60])
        covered = await _git(seed, ticket, micro_61)
        await _git(
            seed,
            ticket,
            micro_61,
            reference=KERNEL_REFERENCE,
            release_evidence=ProductReleaseEvidence.SHIPPED_BUILD,
        )
        await _git(
            seed,
            ticket,
            micro_60,
            reference=KERNEL_REFERENCE,
            release_evidence=ProductReleaseEvidence.ADVISORY,
            released_at=ISSUED_AT,
        )

        found = await load_git_product_release_candidates(
            db_session, ticket_id=ticket.id
        )

        assert [c.occurrence_id for c in found] == [covered.id]
        assert set(found[0].siblings) == {
            SiblingProduct(micro_61.cpe, (MICRO_61,)),
            SiblingProduct(micro_60.cpe, (MICRO_60,)),
        }

    async def test_equal_sets_change_nothing(self, db_session: AsyncSession) -> None:
        seed = Seed(db_session)
        ticket = await seed.ticket()
        first = await seed.product()
        second = await seed.product()
        occurrences = [
            await _git(seed, ticket, product, reference=reference)
            for reference in (GIT_REFERENCE, OTHER_GIT_REFERENCE)
            for product in (first, second)
        ]

        found = await selected(db_session, *occurrences)

        for occurrence in occurrences:
            assert _sibling_cpes(found, occurrence) == sorted([first.cpe, second.cpe])

    async def test_two_covering_tracks_add_their_union(
        self, db_session: AsyncSession
    ) -> None:
        """Two tracks that each contain the track's Products both cover it;
        they only overlap each other, so neither gains the other's."""
        seed = Seed(db_session)
        ticket = await seed.ticket()
        shared = await seed.product()
        left = await seed.product()
        right = await seed.product()
        covered = await _git(seed, ticket, shared)
        left_shared = await _git(seed, ticket, shared, reference=OTHER_GIT_REFERENCE)
        await _git(seed, ticket, left, reference=OTHER_GIT_REFERENCE)
        right_shared = await _git(seed, ticket, shared, reference=KERNEL_REFERENCE)
        await _git(seed, ticket, right, reference=KERNEL_REFERENCE)

        found = await selected(db_session, covered, left_shared, right_shared)

        assert _sibling_cpes(found, covered) == sorted(
            [shared.cpe, left.cpe, right.cpe]
        )
        assert _sibling_cpes(found, left_shared) == sorted([shared.cpe, left.cpe])
        assert _sibling_cpes(found, right_shared) == sorted([shared.cpe, right.cpe])

    async def test_overlap_ibs_other_package_and_other_ticket_do_not_cover(
        self, db_session: AsyncSession
    ) -> None:
        """Only a Git track of the same `TicketPackage` whose Products
        contain all of the track's covers it."""
        seed = Seed(db_session)
        ticket = await seed.ticket()
        own = await seed.product()
        mine = await seed.product()
        extra = await seed.product()
        occurrence = await _git(seed, ticket, own)
        await _git(seed, ticket, mine)
        # Overlap without containment: `mine` is missing.
        await _git(seed, ticket, own, reference=OTHER_GIT_REFERENCE)
        await _git(seed, ticket, extra, reference=OTHER_GIT_REFERENCE)
        # Supersets below an IBS track, a Git track of another package, and
        # the same package and codestream of another Ticket.
        for product in (own, mine, extra):
            await seed.occurrence(ticket, product, reference=IBS_REFERENCE)
            await _git(
                seed,
                ticket,
                product,
                package_name=OTHER_PACKAGE,
                reference=KERNEL_REFERENCE,
            )
        other_ticket = await seed.ticket()
        for product in (own, mine, extra):
            await _git(seed, other_ticket, product, reference=KERNEL_REFERENCE)

        found = await selected(db_session, occurrence)

        assert _sibling_cpes(found, occurrence) == sorted([own.cpe, mine.cpe])

    @pytest.mark.parametrize(
        "excluded",
        [
            pytest.param("track", id="excluded-track"),
            pytest.param("product", id="excluded-product"),
        ],
    )
    async def test_excluded_covering_track_or_product_still_covers(
        self, db_session: AsyncSession, excluded: Literal["track", "product"]
    ) -> None:
        seed = Seed(db_session)
        ticket = await seed.ticket()
        micro_61 = await seed.product(current=[MICRO_61])
        micro_60 = await seed.product(current=[MICRO_60])
        covered = await _git(seed, ticket, micro_61)
        await _git(
            seed,
            ticket,
            micro_61,
            reference=KERNEL_REFERENCE,
            excluded=excluded if excluded == "track" else None,
        )
        await _git(
            seed,
            ticket,
            micro_60,
            reference=KERNEL_REFERENCE,
            excluded=excluded if excluded == "product" else None,
        )

        found = await selected(db_session, covered)

        assert _sibling_cpes(found, covered) == sorted([micro_61.cpe, micro_60.cpe])

    async def _kernel_world(
        self,
        world: ReleaseWorld,
        *,
        covering: bool,
        ships_fix: bool = True,
        **covering_kwargs: Any,
    ) -> tuple[Occurrence, list[Occurrence], ProductServer]:
        """The topology of #1590: `micro_61` below `GIT_REFERENCE` and,
        when `covering`, below `KERNEL_REFERENCE` with `micro_60`. Only an
        advisory of `micro_60` names the CVE; a later update publishes
        build `2.1` with one issued time to both Products, whose advisory
        of `micro_61` does not name it. `micro_61` ships its first build
        `0.1`, whose changelog does not name the CVE, and, when
        `ships_fix`, build `2.1`, whose changelog does. `covering_kwargs`
        apply to the occurrences below the covering track."""
        seed = Seed(world.session, world)
        ticket = await seed.ticket()
        micro_61 = await seed.product(current=[MICRO_61])
        micro_60 = await seed.product(current=[MICRO_60])
        covered = await _git(seed, ticket, micro_61)
        others = []
        if covering:
            others = [
                await _git(
                    seed,
                    ticket,
                    micro_61,
                    reference=KERNEL_REFERENCE,
                    **covering_kwargs,
                ),
                await _git(
                    seed,
                    ticket,
                    micro_60,
                    reference=KERNEL_REFERENCE,
                    **covering_kwargs,
                ),
            ]
        await seed.commit()
        assert covered.cve_id is not None
        later = ISSUED + 86_400
        repositories = ProductServer()
        repositories.add(
            MICRO_60,
            updateinfo=updates(
                security("SUSE-FLES-Micro-6.0-1", covered.cve_id, release="1.1"),
                security(
                    "SUSE-FLES-Micro-6.0-2",
                    "CVE-2024-10001",
                    release="2.1",
                    issued=later,
                ),
            ),
        )
        builds = {build(release="0.1"): fixes()}
        if ships_fix:
            builds[build(release="2.1")] = fixes(covered.cve_id)
        repositories.ship(
            MICRO_61,
            builds,
            updateinfo=updates(
                security(
                    "SUSE-FLES-Micro-6.1-2",
                    "CVE-2024-10001",
                    release="2.1",
                    issued=later,
                )
            ),
        )
        return covered, others, repositories

    async def test_covered_track_records_the_shipped_build_of_the_covering_one(
        self, world: ReleaseWorld
    ) -> None:
        """Regression (#1590): the fix time comes only from an advisory of
        a Product of the covering track; the covered occurrence records
        `shipped_build` in the same invocation as its covering occurrence,
        with the same context advisory."""
        covered, (covering, micro_60), repositories = await self._kernel_world(
            world, covering=True
        )

        result = await _reconcile(world, repositories, covered, covering, micro_60)

        assert result == _summary(selected=3, updated=3)
        assert await release_evidence(world, covered) == "shipped_build"
        assert await release_evidence(world, covering) == "shipped_build"
        events = await events_of(world, covered.ticket_id)
        assert sorted(events, key=repr) == sorted(
            [
                released_event(micro_60, "SUSE-FLES-Micro-6.0-1", ISSUED_Z),
                released_event(covering, "SUSE-FLES-Micro-6.0-2", None),
                released_event(covered, "SUSE-FLES-Micro-6.0-2", None),
            ],
            key=repr,
        )

    async def test_covered_track_records_after_the_covering_one_released(
        self, world: ReleaseWorld
    ) -> None:
        """Every covering occurrence recorded its evidence in an earlier
        invocation; a later one selects only the covered occurrence, which
        records `shipped_build` with the same context advisory."""
        covered, _released, repositories = await self._kernel_world(
            world,
            covering=True,
            release_evidence=ProductReleaseEvidence.SHIPPED_BUILD,
        )
        session = await world.open_session()
        candidates = await load_git_product_release_candidates(
            session, ticket_id=covered.ticket_id
        )
        await session.rollback()
        assert [c.occurrence_id for c in candidates] == [covered.id]

        result = await _reconcile(world, repositories, candidates=candidates)

        assert result == _summary(selected=1, updated=1)
        assert await events_of(world, covered.ticket_id) == [
            released_event(covered, "SUSE-FLES-Micro-6.0-2", None)
        ]

    async def test_no_covering_track_records_nothing(self, world: ReleaseWorld) -> None:
        """The same repositories without the covering track: no advisory of
        the track's own Products names the fix, and the first build lacks
        it in its changelog, so nothing is recorded (Accepted Limitations,
        Fix without an advisory after the first shipment)."""
        covered, _others, repositories = await self._kernel_world(world, covering=False)

        result = await _reconcile(world, repositories, covered)

        assert result == _summary(selected=1, no_op=1)
        assert await release_evidence(world, covered) is None
        assert repositories.requested(MICRO_60, "updateinfo") == 0
        assert repositories.header_requests(MICRO_61) == 1

    async def test_product_without_evidence_below_the_covering_track_either(
        self, world: ReleaseWorld
    ) -> None:
        """A Product that ships no qualifying build has no evidence below
        the covering track, and none below the covered one."""
        covered, (covering, _micro_60), repositories = await self._kernel_world(
            world, covering=True, ships_fix=False
        )

        result = await _reconcile(world, repositories, covered, covering)

        assert result == _summary(selected=2, no_op=2)
        assert await release_evidence(world, covered) is None
        assert await release_evidence(world, covering) is None
        assert await events_of(world, covered.ticket_id) == []


# ---------------------------------------------------------------------------
# Evidence end to end (Testing Requirements 4, 5, 6, and 10)
# ---------------------------------------------------------------------------


class TestEvidence:
    async def test_empty_collection_performs_no_http(self, world: ReleaseWorld) -> None:
        server = ProductServer()
        with capture_logs() as logs:
            result = await _reconcile(world, server, candidates=[])

        assert result == _summary()
        assert server.requests == []
        assert logs == [run_completed()]

    async def test_advisory_and_shipped_build_record_one_event_each(
        self, world: ReleaseWorld, units: UnitSessions
    ) -> None:
        server_occurrence, bci, repositories = await _shipped_world(world)
        hook = Outcomes()

        with capture_logs() as logs:
            result = await _reconcile(
                world, repositories, server_occurrence, bci, hook=hook
            )

        assert result == _summary(selected=2, updated=2)
        assert sorted(hook.kinds) == sorted(
            [(server_occurrence.id, "updated"), (bci.id, "updated")]
        )
        assert await released_at(world, server_occurrence) == ISSUED_AT
        assert await release_evidence(world, server_occurrence) == "advisory"
        assert await released_at(world, bci) is None
        assert await release_evidence(world, bci) == "shipped_build"
        assert await events_of(world, bci.ticket_id) == [
            released_event(server_occurrence, ADVISORY_ID, ISSUED_Z),
            released_event(bci, ADVISORY_ID, None),
        ]
        assert len(units.sessions) == 2
        assert logs == [run_completed(selected=2, updated=2)]

    async def test_shipped_build_resolves_the_ticket(self, world: ReleaseWorld) -> None:
        server_occurrence, bci, repositories = await _shipped_world(
            world,
            status=TicketStatus.ANALYZED,
            assessed=True,
            track_status=PackageStatus.FIXED,
        )

        await _reconcile(world, repositories, server_occurrence, bci)

        assert await ticket_status(world, bci.ticket_id) == (
            TicketStatus.RESOLVED.value
        )
        assert (await events_of(world, bci.ticket_id))[-1] == status_event(
            TicketStatus.ANALYZED.value, TicketStatus.RESOLVED.value
        )

    async def test_product_below_two_git_tracks_records_the_same_advisory(
        self, world: ReleaseWorld
    ) -> None:
        seed = Seed(world.session, world)
        ticket = await seed.ticket()
        product = await seed.product(current=[MICRO])
        first = await _git(seed, ticket, product)
        second = await _git(seed, ticket, product, reference=OTHER_GIT_REFERENCE)
        await seed.commit()
        assert first.cve_id is not None
        repositories = ProductServer()
        repositories.add(MICRO, updateinfo=updates(security(ADVISORY_ID, first.cve_id)))

        result = await _reconcile(world, repositories, first, second)

        assert result == _summary(selected=2, updated=2)
        events = await events_of(world, ticket.id)
        assert sorted(events, key=repr) == sorted(
            [
                released_event(first, ADVISORY_ID, ISSUED_Z),
                released_event(second, ADVISORY_ID, ISSUED_Z),
            ],
            key=repr,
        )
        # One examination serves both occurrences.
        assert repositories.requested(MICRO, "updateinfo") == 1

    async def test_duplicate_candidates_are_processed_once(
        self, world: ReleaseWorld
    ) -> None:
        server_occurrence, _bci, repositories = await _shipped_world(world)
        (candidate,) = await _candidates(world, server_occurrence)

        result = await _reconcile(
            world, repositories, candidates=[candidate, candidate]
        )

        assert result == _summary(selected=1, updated=1)
        assert len(await events_of(world, server_occurrence.ticket_id)) == 1

    async def test_advisory_match_requests_no_primary(
        self, world: ReleaseWorld
    ) -> None:
        server_occurrence, _bci, repositories = await _shipped_world(world)

        await _reconcile(world, repositories, server_occurrence)

        assert repositories.requested(SERVER, "primary") == 0

    async def test_incomplete_advisory_evaluation_gets_no_build_evaluation(
        self, world: ReleaseWorld
    ) -> None:
        """A failed `updateinfo` fails the occurrence; its Product's
        primary, which would ship a qualifying build, is never read."""
        seed = Seed(world.session, world)
        ticket = await seed.ticket()
        product = await seed.product(current=[BCI, SERVER])
        occurrence = await _git(seed, ticket, product)
        await seed.commit()
        assert occurrence.cve_id is not None
        repositories = ProductServer()
        # Were the failed occurrence passed on to the build stage, the
        # Server's security advisory would set a fix time and its primary,
        # which ships that build, would record `shipped_build`; were its
        # traversal continued, the advisory would record `advisory`.
        repositories.add(
            SERVER,
            updateinfo=updates(security(ADVISORY_ID, occurrence.cve_id)),
            primary=ships(build()),
        )
        repositories.fail(BCI, 503)
        hook = Outcomes()

        with capture_logs() as logs:
            result = await _reconcile(world, repositories, occurrence, hook=hook)

        assert result == _summary(selected=1, failed=1)
        assert hook.kinds == [(occurrence.id, "failed")]
        assert repositories.requested(SERVER, "primary") == 0
        assert logs == [
            repository_failed(BCI, "updateinfo", 1, "http_status", 503),
            occurrence_failed(occurrence, BCI, "http_status"),
            run_completed(selected=1, failed=1),
        ]
        assert await events_of(world, ticket.id) == []

    async def test_no_evidence_is_a_no_op_without_event(
        self, world: ReleaseWorld, units: UnitSessions
    ) -> None:
        seed = Seed(world.session, world)
        occurrence = await _git(
            seed, await seed.ticket(), await seed.product(current=[BCI])
        )
        await seed.commit()
        repositories = ProductServer()
        # No track advisory, and no build of the package for the shipped
        # changelog evidence.
        repositories.add(BCI, primary=ships("other-1.0-1.1.src.rpm"))
        hook = Outcomes()

        with capture_logs() as logs:
            result = await _reconcile(world, repositories, occurrence, hook=hook)

        assert result == _summary(selected=1, no_op=1)
        assert hook.kinds == [(occurrence.id, "no_op")]
        assert units.sessions == []
        assert logs == [run_completed(selected=1, no_op=1)]
        assert await events_of(world, occurrence.ticket_id) == []

    async def test_shared_failure_is_logged_once_and_counts_each_occurrence(
        self, world: ReleaseWorld
    ) -> None:
        seed = Seed(world.session, world)
        product = await seed.product(current=[SERVER])
        first = await _git(seed, await seed.ticket(), product)
        second = await _git(seed, await seed.ticket(), product)
        await seed.commit()
        repositories = ProductServer()
        repositories.fail(SERVER, 500)

        with capture_logs() as logs:
            result = await _reconcile(world, repositories, first, second)

        assert result == _summary(selected=2, failed=2)
        assert logged(logs, REPOSITORY_FAILED) == [
            repository_failed(SERVER, "updateinfo", 2, "http_status", 500)
        ]
        assert len(logged(logs, OCCURRENCE_FAILED)) == 2

    async def test_build_stage_sibling_failure_is_logged_once_per_invocation(
        self, world: ReleaseWorld
    ) -> None:
        """A released, unselected sibling whose `updateinfo` fails is first
        examined in the build stage: one repository event counting only the
        occurrences of the Product that requested it, none when a later
        Product reuses the failure, and each occurrence fails with it."""
        seed = Seed(world.session, world)
        ticket = await seed.ticket()
        failing = await seed.product(current=[SERVER])
        fixing = await seed.product(current=[SERVER_UPDATES])
        first = await _git(seed, ticket, await seed.product(current=[BCI]))
        second = await _git(seed, ticket, await seed.product(current=[MICRO]))
        released = {"release_evidence": ProductReleaseEvidence.SHIPPED_BUILD}
        await _git(seed, ticket, failing, **released)
        await _git(seed, ticket, fixing, **released)
        await seed.commit()
        assert first.cve_id is not None
        repositories = ProductServer()
        repositories.fail(SERVER, 500)
        repositories.add(
            SERVER_UPDATES, updateinfo=updates(security(ADVISORY_ID, first.cve_id))
        )
        repositories.add(BCI, primary=ships("other-1.0-1.1.src.rpm"))
        repositories.add(MICRO, primary=ships("other-1.0-1.1.src.rpm"))

        with capture_logs() as logs:
            result = await _reconcile(world, repositories, first, second)

        assert result == _summary(selected=2, failed=2)
        assert logged(logs, REPOSITORY_FAILED) == [
            repository_failed(SERVER, "updateinfo", 1, "http_status", 500)
        ]
        assert sorted(
            (entry["ticket_package_product_id"], entry["repository"])
            for entry in logged(logs, OCCURRENCE_FAILED)
        ) == sorted([(str(first.id), SERVER), (str(second.id), SERVER)])
        assert repositories.requested(SERVER) == 1

    async def test_failed_primary_is_logged_with_its_data_type(
        self, world: ReleaseWorld
    ) -> None:
        seed = Seed(world.session, world)
        ticket = await seed.ticket()
        occurrence = await _git(seed, ticket, await seed.product(current=[BCI]))
        await _git(
            seed,
            ticket,
            await seed.product(current=[SERVER]),
            release_evidence=ProductReleaseEvidence.SHIPPED_BUILD,
        )
        await seed.commit()
        assert occurrence.cve_id is not None
        repositories = ProductServer()
        repositories.add(
            SERVER, updateinfo=updates(security(ADVISORY_ID, occurrence.cve_id))
        )
        repositories.add(BCI, primary=ships(build()))
        repositories.script(
            repositories.artifact_url(BCI, "primary"),
            lambda _: xml_response(b"<html/>", status=502, content_type="text/html"),
        )

        with capture_logs() as logs:
            result = await _reconcile(world, repositories, occurrence)

        assert result == _summary(selected=1, failed=1)
        assert logs == [
            repository_failed(BCI, "primary", 1, "http_status", 502),
            occurrence_failed(occurrence, BCI, "http_status"),
            run_completed(selected=1, failed=1),
        ]
        assert await events_of(world, ticket.id) == []

    async def test_logs_carry_no_raw_upstream_data(self, world: ReleaseWorld) -> None:
        marker = "fictional-private-marker"
        seed = Seed(world.session, world)
        occurrence = await _git(
            seed, await seed.ticket(), await seed.product(current=[SERVER])
        )
        await seed.commit()
        repositories = ProductServer()
        repositories.script(
            repositories.repomd_url(SERVER),
            lambda _: xml_response(f"<repomd>{marker}</repomd>".encode()),
        )

        with capture_logs() as logs:
            await _reconcile(world, repositories, occurrence)

        assert marker not in repr(logs)
        assert TEST_BASE_URL not in repr(logs)


# ---------------------------------------------------------------------------
# Shipped changelog evidence end to end (Testing Requirements 6, 7, 8, 11)
# ---------------------------------------------------------------------------

_MAINTAINER: Final = "Fictional Maintainer <maintainer@example.test>"
"""Changelog text that must never reach a log."""
_SUFFIXLESS_UPDATES: Final = "SUSE:Updates:FLES:16.0"
"""An update repository without a terminal architecture: first in the
repository order."""


def _changelog(*cves: str | None) -> list[str]:
    """Changelog entries naming `cves`, with a fictional maintainer line."""
    return [*fixes(*(cve for cve in cves if cve is not None)), f"- By {_MAINTAINER}."]


class TestShippedChangelog:
    async def test_every_build_naming_the_cve_records_the_repository(
        self, world: ReleaseWorld, units: UnitSessions
    ) -> None:
        """A Product without `updateinfo` and without any advisory: every
        build of its `SUSE:Products:` repository names the CVE. Its
        `SUSE:Updates:` repository, first in the repository order and
        shipping a build without the CVE, never decides: its `primary` is
        not requested."""
        seed = Seed(world.session, world)
        occurrence = await _git(
            seed,
            await seed.ticket(),
            await seed.product(current=[_SUFFIXLESS_UPDATES, BCI]),
        )
        await seed.commit()
        repositories = ProductServer()
        repositories.ship(
            BCI,
            {
                build(release="160000.1.1"): _changelog(occurrence.cve_id),
                build(release="160000.2.1"): _changelog(occurrence.cve_id),
            },
        )
        repositories.ship(
            _SUFFIXLESS_UPDATES, {build(release="160000.3.1"): _changelog(None)}
        )
        hook = Outcomes()

        with capture_logs() as logs:
            result = await _reconcile(world, repositories, occurrence, hook=hook)

        assert result == _summary(selected=1, updated=1)
        assert hook.kinds == [(occurrence.id, "updated")]
        assert await release_evidence(world, occurrence) == "shipped_changelog"
        assert await released_at(world, occurrence) is None
        assert await events_of(world, occurrence.ticket_id) == [
            changelog_event(occurrence, BCI)
        ]
        assert len(units.sessions) == 1
        assert repositories.header_requests(BCI) == 2
        # Only the `repomd.xml` of its `updateinfo` examination.
        assert repositories.requested(_SUFFIXLESS_UPDATES) == 1
        assert repositories.header_requests(_SUFFIXLESS_UPDATES) == 0
        assert logs == [run_completed(selected=1, updated=1)]

    async def test_product_whose_advisories_never_name_the_cve(
        self, world: ReleaseWorld
    ) -> None:
        """Its own advisory names the package but another CVE: no advisory,
        no fix time, then the changelogs decide."""
        seed = Seed(world.session, world)
        occurrence = await _git(
            seed, await seed.ticket(), await seed.product(current=[SERVER])
        )
        await seed.commit()
        repositories = ProductServer()
        repositories.ship(
            SERVER,
            {build(): _changelog(occurrence.cve_id)},
            updateinfo=updates(security(ADVISORY_ID, "CVE-2099-99999999")),
        )

        result = await _reconcile(world, repositories, occurrence)

        assert result == _summary(selected=1, updated=1)
        assert await events_of(world, occurrence.ticket_id) == [
            changelog_event(occurrence, SERVER)
        ]

    async def test_build_without_the_cve_is_a_no_op(
        self, world: ReleaseWorld, units: UnitSessions
    ) -> None:
        seed = Seed(world.session, world)
        occurrence = await _git(
            seed, await seed.ticket(), await seed.product(current=[BCI])
        )
        await seed.commit()
        repositories = ProductServer()
        repositories.ship(
            BCI,
            {
                build(release="160000.1.1"): _changelog(None),
                build(release="160000.2.1"): _changelog(occurrence.cve_id),
            },
        )

        with capture_logs() as logs:
            result = await _reconcile(world, repositories, occurrence)

        assert result == _summary(selected=1, no_op=1)
        assert units.sessions == []
        # The first build in file name order lacks it: no later header.
        assert repositories.header_requests(BCI) == 1
        assert logs == [run_completed(selected=1, no_op=1)]
        assert await events_of(world, occurrence.ticket_id) == []

    async def test_shipped_changelog_resolves_the_ticket(
        self, world: ReleaseWorld
    ) -> None:
        seed = Seed(world.session, world)
        owner = await seed.ticket(status=TicketStatus.ANALYZED, assessed=True)
        occurrence = await _git(
            seed,
            owner,
            await seed.product(current=[BCI]),
            track_status=PackageStatus.FIXED,
        )
        await seed.commit()
        repositories = ProductServer()
        repositories.ship(BCI, {build(): _changelog(occurrence.cve_id)})

        await _reconcile(world, repositories, occurrence)

        assert await ticket_status(world, owner.id) == TicketStatus.RESOLVED.value
        assert await events_of(world, owner.id) == [
            changelog_event(occurrence, BCI),
            status_event(TicketStatus.ANALYZED.value, TicketStatus.RESOLVED.value),
        ]

    async def test_no_changelog_evaluation_after_a_shipped_build_match(
        self, world: ReleaseWorld
    ) -> None:
        """The BCI build qualifies: `shipped_build` is recorded and no
        package header is read, although its changelog lacks the CVE."""
        server_occurrence, bci, repositories = await _shipped_world(world)
        repositories.ship(BCI, {build(): _changelog(None)})

        result = await _reconcile(world, repositories, server_occurrence, bci)

        assert result == _summary(selected=2, updated=2)
        assert await release_evidence(world, bci) == "shipped_build"
        assert repositories.header_requests() == 0

    async def test_no_changelog_evaluation_after_an_incomplete_shipped_build(
        self, world: ReleaseWorld
    ) -> None:
        """A failed sibling `updateinfo` without a fix time fails the
        shipped build evaluation: the Product's `primary`, whose build
        names the CVE, is never read."""
        seed = Seed(world.session, world)
        ticket = await seed.ticket()
        occurrence = await _git(seed, ticket, await seed.product(current=[BCI]))
        await _git(
            seed,
            ticket,
            await seed.product(current=[SERVER]),
            release_evidence=ProductReleaseEvidence.SHIPPED_BUILD,
        )
        await seed.commit()
        repositories = ProductServer()
        repositories.fail(SERVER, 500)
        repositories.ship(BCI, {build(): _changelog(occurrence.cve_id)})

        with capture_logs() as logs:
            result = await _reconcile(world, repositories, occurrence)

        assert result == _summary(selected=1, failed=1)
        assert logs == [
            repository_failed(SERVER, "updateinfo", 1, "http_status", 500),
            occurrence_failed(occurrence, SERVER, "http_status"),
            run_completed(selected=1, failed=1),
        ]
        assert repositories.requested(BCI, "primary") == 0
        assert repositories.header_requests() == 0

    async def test_no_changelog_evaluation_after_a_failed_shipped_build_primary(
        self, world: ReleaseWorld
    ) -> None:
        """With a fix time, a failed `primary` of the Product and no match
        fail the shipped build evaluation; no header is read, even through
        another complete changelog repository."""
        seed = Seed(world.session, world)
        ticket = await seed.ticket()
        occurrence = await _git(
            seed, ticket, await seed.product(current=[BCI, SERVER_AARCH64])
        )
        await _git(
            seed,
            ticket,
            await seed.product(current=[SERVER]),
            release_evidence=ProductReleaseEvidence.SHIPPED_BUILD,
        )
        await seed.commit()
        assert occurrence.cve_id is not None
        repositories = ProductServer()
        repositories.add(
            SERVER,
            updateinfo=updates(
                security(ADVISORY_ID, occurrence.cve_id, release="160000.9.1")
            ),
        )
        repositories.ship(BCI, {build(): _changelog(occurrence.cve_id)})
        repositories.ship(SERVER_AARCH64, {build(): _changelog(occurrence.cve_id)})
        # The later repository fails: a changelog evaluation would decide by
        # the complete BCI repository and read its header.
        repositories.script(
            repositories.artifact_url(SERVER_AARCH64, "primary"),
            lambda _: xml_response(b"<html/>", status=502, content_type="text/html"),
        )

        with capture_logs() as logs:
            result = await _reconcile(world, repositories, occurrence)

        assert result == _summary(selected=1, failed=1)
        assert logged(logs, OCCURRENCE_FAILED) == [
            occurrence_failed(occurrence, SERVER_AARCH64, "http_status")
        ]
        assert repositories.header_requests() == 0

    async def test_failed_header_is_logged_once_and_fails_each_occurrence(
        self, world: ReleaseWorld
    ) -> None:
        """Two Products that list the same build in one repository: the
        header examination is performed once, for the first Product in CPE
        order, logged once with its data type and that Product's
        requester, and reused by the second Product without another log."""
        seed = Seed(world.session, world)
        ticket = await seed.ticket()
        products = [await seed.product(current=[SERVER]) for _ in range(2)]
        occurrences = {
            product.cpe: await _git(seed, ticket, product) for product in products
        }
        await seed.commit()
        first, second = (occurrences[cpe] for cpe in sorted(occurrences))
        repositories = ProductServer()
        locations = repositories.ship(SERVER, {build(): _changelog(first.cve_id)})
        repositories.script(
            repositories.package_url(SERVER, locations[build()]),
            lambda _: xml_response(b"<html/>", status=403, content_type="text/html"),
        )
        hook = Outcomes()

        with capture_logs() as logs:
            result = await _reconcile(world, repositories, first, second, hook=hook)

        assert result == _summary(selected=2, failed=2)
        assert hook.kinds == [(first.id, "failed"), (second.id, "failed")]
        assert logs == [
            repository_failed(SERVER, "package_header", 1, "http_status", 403),
            occurrence_failed(first, SERVER, "http_status"),
            occurrence_failed(second, SERVER, "http_status"),
            run_completed(selected=2, failed=2),
        ]
        assert repositories.header_requests() == 1
        assert await events_of(world, ticket.id) == []

    async def test_build_without_a_header_location_fails_as_rpm_header(
        self, world: ReleaseWorld
    ) -> None:
        seed = Seed(world.session, world)
        occurrence = await _git(
            seed, await seed.ticket(), await seed.product(current=[BCI])
        )
        await seed.commit()
        repositories = ProductServer()
        repositories.add(BCI, primary=ships(build()))

        with capture_logs() as logs:
            result = await _reconcile(world, repositories, occurrence)

        assert result == _summary(selected=1, failed=1)
        assert logs == [
            repository_failed(BCI, "package_header", 1, "rpm_header"),
            occurrence_failed(occurrence, BCI, "rpm_header"),
            run_completed(selected=1, failed=1),
        ]

    async def test_one_header_examination_shared_by_products_and_repositories(
        self, world: ReleaseWorld
    ) -> None:
        """The same build in two repositories of three Products: one header
        request for all three occurrences."""
        seed = Seed(world.session, world)
        ticket = await seed.ticket()
        first = await _git(seed, ticket, await seed.product(current=[SERVER]))
        second = await _git(seed, ticket, await seed.product(current=[SERVER]))
        third = await _git(seed, ticket, await seed.product(current=[SERVER_AARCH64]))
        await seed.commit()
        repositories = ProductServer()
        repositories.ship(SERVER, {build(): _changelog(first.cve_id)})
        repositories.ship(SERVER_AARCH64, {build(): _changelog(first.cve_id)})

        result = await _reconcile(world, repositories, first, second, third)

        assert result == _summary(selected=3, updated=3)
        assert repositories.header_requests() == 1

        def by_product(rows: list[EventRow]) -> list[EventRow]:
            return sorted(rows, key=lambda row: str(row.detail["product_cpe"]))

        # The context is each occurrence's own deciding repository.
        assert by_product(await events_of(world, ticket.id)) == by_product(
            [
                changelog_event(first, SERVER),
                changelog_event(second, SERVER),
                changelog_event(third, SERVER_AARCH64),
            ]
        )

    async def test_products_are_examined_and_committed_one_at_a_time(
        self, world: ReleaseWorld, units: UnitSessions
    ) -> None:
        """Build stage: per Product in CPE order, its `primary` and package
        header requests, then its unit, which closes before the next
        Product's requests; no request while a unit is open."""
        seed = Seed(world.session, world)
        ticket = await seed.ticket()
        by_cpe = {}
        for repository in (BCI, MICRO):
            product = await seed.product(current=[repository])
            by_cpe[product.cpe] = (await _git(seed, ticket, product), repository)
        await seed.commit()
        (earlier, earlier_repo), (later, later_repo) = (
            by_cpe[cpe] for cpe in sorted(by_cpe)
        )
        repositories = ProductServer()
        # Distinct builds, so that each Product reads its own header.
        for repository, release in ((BCI, "160000.1.1"), (MICRO, "160000.2.1")):
            repositories.ship(
                repository, {build(release=release): _changelog(earlier.cve_id)}
            )
        events: list[str] = []
        units.events = events
        hook = Outcomes(events=events)

        def handle(request: httpx.Request) -> httpx.Response:
            if request.url.host == "download.example.test":
                kind = "header" if request.url.path.endswith(".rpm") else "repodata"
                for repository in (BCI, MICRO):
                    if request.url.path.startswith(repository_path(repository) + "/"):
                        events.append(f"{kind}:{repository}")
            return repositories(request)

        client = httpx.AsyncClient(transport=httpx.MockTransport(handle))
        result = await _reconcile(
            world, repositories, earlier, later, hook=hook, client=client
        )

        assert result == _summary(selected=2, updated=2)
        unit = ["unit", "commit", "hook:updated", "close"]
        # Advisory stage: one `repomd.xml` each, without an `updateinfo`.
        assert sorted(events[:2]) == [f"repodata:{BCI}", f"repodata:{MICRO}"]
        build_stage = _collapsed(events[2:])
        assert build_stage == [
            f"repodata:{earlier_repo}",
            f"header:{earlier_repo}",
            *unit,
            f"repodata:{later_repo}",
            f"header:{later_repo}",
            *unit,
        ]
        assert [o for o, _ in hook.kinds] == [earlier.id, later.id]

    async def test_release_committed_after_selection_is_a_silent_no_op(
        self, world: ReleaseWorld
    ) -> None:
        seed = Seed(world.session, world)
        occurrence = await _git(
            seed, await seed.ticket(), await seed.product(current=[BCI])
        )
        await seed.commit()
        repositories = ProductServer()
        repositories.ship(BCI, {build(): _changelog(occurrence.cve_id)})
        candidates = await _candidates(world, occurrence)
        await _commit(
            world,
            update(TicketPackageProduct)
            .where(TicketPackageProduct.id == occurrence.id)
            .values(
                release_evidence=ProductReleaseEvidence.SHIPPED_CHANGELOG.value,
                released_at=None,
            ),
        )

        with capture_logs() as logs:
            result = await _reconcile(world, repositories, candidates=candidates)

        assert result == _summary(selected=1, no_op=1)
        assert logs == [run_completed(selected=1, no_op=1)]
        assert await events_of(world, occurrence.ticket_id) == []


# ---------------------------------------------------------------------------
# Stages and transactions (Testing Requirement 7)
# ---------------------------------------------------------------------------


def _recording(server: ProductServer, events: list[str]) -> httpx.AsyncClient:
    """A client over `server` that appends `http:<repository root>` per
    request below the download front door."""

    def handle(request: httpx.Request) -> httpx.Response:
        if request.url.host == "download.example.test":
            events.append("http:" + request.url.path.split("/repodata/")[0])
        return server(request)

    return httpx.AsyncClient(transport=httpx.MockTransport(handle))


def _collapsed(events: list[str]) -> list[str]:
    """`events` with consecutive repetitions of one event collapsed."""
    collapsed: list[str] = []
    for event in events:
        if not collapsed or collapsed[-1] != event:
            collapsed.append(event)
    return collapsed


class TestStages:
    async def test_stage_and_product_order_and_no_request_inside_a_unit(
        self, world: ReleaseWorld, units: UnitSessions
    ) -> None:
        """The advisory stage examines every occurrence before its first
        unit; then, per Product in CPE order, the Product's examinations
        precede its units, which close before the next Product's
        examinations; no request is sent while a unit is open."""
        seed = Seed(world.session, world)
        ticket = await seed.ticket()
        server_product = await seed.product(current=[SERVER])
        first_product = await seed.product(current=[BCI])
        second_product = await seed.product(current=[MICRO])
        server_occurrence = await _git(seed, ticket, server_product)
        a = await _git(seed, ticket, first_product)
        b = await _git(seed, ticket, second_product)
        await seed.commit()
        assert a.cve_id is not None
        repositories = ProductServer()
        repositories.add(SERVER, updateinfo=updates(security(ADVISORY_ID, a.cve_id)))
        repositories.add(BCI, primary=ships(build()))
        repositories.add(MICRO, primary=ships(build()))
        events: list[str] = []
        units.events = events
        hook = Outcomes(events=events)

        await _reconcile(
            world,
            repositories,
            server_occurrence,
            a,
            b,
            hook=hook,
            client=_recording(repositories, events),
        )

        root = {name: "http:" + repository_path(name) for name in (SERVER, BCI, MICRO)}
        unit = ["unit", "commit", "hook:updated", "close"]
        (earlier, _), (later, _) = sorted(
            [(BCI, first_product.cpe), (MICRO, second_product.cpe)],
            key=lambda item: item[1],
        )
        # Advisory stage: the `repomd.xml` of all three, then the Server
        # updateinfo; its match's unit; then each build-stage Product (the
        # sibling updateinfo was examined in the advisory stage, so only
        # the Product's own primary is requested) followed by its unit.
        advisory_stage = _collapsed(events)[: _collapsed(events).index("unit")]
        assert set(advisory_stage) == set(root.values())
        assert _collapsed(events)[len(advisory_stage) :] == [
            *unit,
            root[earlier],
            *unit,
            root[later],
            *unit,
        ]
        assert [o for o, _ in hook.kinds] == [
            server_occurrence.id,
            *(
                o.id
                for _, o in sorted(
                    [(first_product.cpe, a), (second_product.cpe, b)],
                    key=lambda item: item[0],
                )
            ),
        ]

    async def test_committed_outcomes_survive_a_later_product_failure(
        self, world: ReleaseWorld
    ) -> None:
        seed = Seed(world.session, world)
        ticket = await seed.ticket()
        server_product = await seed.product(current=[SERVER])
        first = await seed.product(current=[BCI])
        second = await seed.product(current=[MICRO])
        await _git(seed, ticket, server_product)
        by_product = {
            first.cpe: (await _git(seed, ticket, first), BCI),
            second.cpe: (await _git(seed, ticket, second), MICRO),
        }
        await seed.commit()
        (earlier, earlier_repo), (later, later_repo) = (
            by_product[cpe] for cpe in sorted(by_product)
        )
        assert earlier.cve_id is not None
        repositories = ProductServer()
        repositories.add(
            SERVER, updateinfo=updates(security(ADVISORY_ID, earlier.cve_id))
        )
        repositories.add(earlier_repo, primary=ships(build()))
        repositories.add(later_repo, primary=ships(build()))
        primary_url = repositories.artifact_url(later_repo, "primary")

        def interrupt(_: httpx.Request) -> httpx.Response:
            raise SoftTimeLimitExceeded()

        repositories.script(primary_url, interrupt)

        with pytest.raises(SoftTimeLimitExceeded):
            await _reconcile(world, repositories, earlier, later)

        assert await release_evidence(world, earlier) == "shipped_build"
        assert await release_evidence(world, later) is None

    async def test_database_error_fails_only_its_occurrence(
        self, world: ReleaseWorld, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        server_occurrence, bci, repositories = await _shipped_world(world)
        original = package_service.record_product_release

        async def failing(db: AsyncSession, **kwargs: Any) -> Any:
            if kwargs["ticket_package_product_id"] == server_occurrence.id:
                await original(db, **kwargs)
                raise OperationalError("UPDATE", None, Exception("fictional"))
            return await original(db, **kwargs)

        monkeypatch.setattr(package_service, "record_product_release", failing)
        hook = Outcomes()

        with capture_logs() as logs:
            result = await _reconcile(
                world, repositories, server_occurrence, bci, hook=hook
            )

        assert result == _summary(selected=2, updated=1, failed=1)
        assert logged(logs, OCCURRENCE_FAILED) == [
            occurrence_failed(server_occurrence, None, "database")
        ]
        assert await release_evidence(world, server_occurrence) is None
        assert await release_evidence(world, bci) == "shipped_build"
        assert await events_of(world, bci.ticket_id) == [
            released_event(bci, ADVISORY_ID, None)
        ]

    async def test_commit_exception_terminates_the_invocation(
        self,
        world: ReleaseWorld,
        units: UnitSessions,
        publication: Publish,
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        """The first unit registered a convergence effect, then its commit
        fails: nothing is published or persisted, and the next occurrence
        is not processed."""
        server_occurrence, bci, repositories = await _shipped_world(world)
        registered = register_after_release(monkeypatch)
        error = OperationalError("COMMIT", None, Exception("fictional reset"))
        units.failing_commit = (0, error)
        hook = Outcomes()

        with capture_logs() as logs, pytest.raises(OperationalError) as raised:
            await _reconcile(world, repositories, server_occurrence, bci, hook=hook)

        assert raised.value is error
        assert registered == [server_occurrence.ticket_id]
        assert hook.received == []
        assert publication.calls == []
        assert len(units.sessions) == 1
        assert logged(logs, RUN_COMPLETED) == []
        assert await release_evidence(world, server_occurrence) is None
        assert await release_evidence(world, bci) is None
        assert await events_of(world, bci.ticket_id) == []

    async def test_unit_is_flushed_before_its_commit(
        self, world: ReleaseWorld, units: UnitSessions
    ) -> None:
        """At the start of each commit (before its own flush) the unit has
        no pending insert, update, or delete: the release, its event, and
        the reconciliation were flushed by the service."""
        server_occurrence, bci, repositories = await _shipped_world(world)
        pending: list[tuple[int, int, int]] = []

        def before_commit(session: Session) -> None:
            pending.append((len(session.new), len(session.dirty), len(session.deleted)))

        units.before_commit = before_commit

        result = await _reconcile(world, repositories, server_occurrence, bci)

        assert result == _summary(selected=2, updated=2)
        assert pending == [(0, 0, 0), (0, 0, 0)]


# ---------------------------------------------------------------------------
# Races (Testing Requirement 7)
# ---------------------------------------------------------------------------


async def _commit(world: ReleaseWorld, *statements: Any) -> None:
    session = await world.open_session()
    for statement in statements:
        await session.execute(statement)
    await session.commit()


class TestRaces:
    @pytest.mark.parametrize(
        ("evidence", "winner_at"),
        [
            pytest.param(ProductReleaseEvidence.ADVISORY, ISSUED_AT, id="advisory"),
            pytest.param(ProductReleaseEvidence.SHIPPED_BUILD, None, id="shipped"),
            pytest.param(
                ProductReleaseEvidence.SHIPPED_CHANGELOG, None, id="changelog"
            ),
        ],
    )
    async def test_release_committed_after_selection_is_a_silent_no_op(
        self,
        world: ReleaseWorld,
        evidence: ProductReleaseEvidence,
        winner_at: datetime | None,
    ) -> None:
        server_occurrence, bci, repositories = await _shipped_world(world)
        candidates = await _candidates(world, server_occurrence, bci)
        await _commit(
            world,
            update(TicketPackageProduct)
            .where(TicketPackageProduct.id.in_([server_occurrence.id, bci.id]))
            .values(release_evidence=evidence.value, released_at=winner_at),
        )
        hook = Outcomes()

        with capture_logs() as logs:
            result = await _reconcile(
                world, repositories, candidates=candidates, hook=hook
            )

        assert result == _summary(selected=2, no_op=2)
        assert logs == [run_completed(selected=2, no_op=2)]
        assert await events_of(world, bci.ticket_id) == []
        assert await release_evidence(world, bci) == evidence.value

    @pytest.mark.parametrize(
        "status", [TicketStatus.IGNORED, TicketStatus.DUPLICATED], ids=str
    )
    async def test_ticket_leaving_the_operable_states_is_stale(
        self, world: ReleaseWorld, status: TicketStatus
    ) -> None:
        server_occurrence, _bci, repositories = await _shipped_world(world)
        candidates = await _candidates(world, server_occurrence)
        seed = Seed(world.session, world)
        canonical = await seed.ticket(with_cve=False)
        await seed.commit()
        values: dict[str, Any] = {
            "status": status.value,
            "ignore_reason": ignore_reason_for(status),
        }
        if status is TicketStatus.DUPLICATED:
            values["duplicate_of_id"] = canonical.id
        await _commit(
            world,
            update(Ticket)
            .where(Ticket.id == server_occurrence.ticket_id)
            .values(**values),
        )

        with capture_logs() as logs:
            result = await _reconcile(world, repositories, candidates=candidates)

        assert result == _summary(selected=1, no_op=1)
        assert logs == [
            occurrence_stale(server_occurrence, "ticket_not_operable"),
            run_completed(selected=1, no_op=1),
        ]
        assert await release_evidence(world, server_occurrence) is None
        assert await events_of(world, server_occurrence.ticket_id) == []

    async def test_changed_scope_is_stale(self, world: ReleaseWorld) -> None:
        server_occurrence, _bci, repositories = await _shipped_world(world)
        candidates = await _candidates(world, server_occurrence)
        seed = Seed(world.session, world)
        cve = await seed.cve()
        await seed.commit()
        await _commit(
            world,
            update(Ticket)
            .where(Ticket.id == server_occurrence.ticket_id)
            .values(cve_id=cve.id),
        )

        with capture_logs() as logs:
            result = await _reconcile(world, repositories, candidates=candidates)

        assert result == _summary(selected=1, no_op=1)
        assert logs[0] == occurrence_stale(server_occurrence, "scope_changed")
        assert await release_evidence(world, server_occurrence) is None
        assert await events_of(world, server_occurrence.ticket_id) == []

    @pytest.mark.parametrize(
        ("evidence", "winner_at"),
        [
            pytest.param(ProductReleaseEvidence.ADVISORY, ISSUED_AT, id="advisory"),
            pytest.param(ProductReleaseEvidence.SHIPPED_BUILD, None, id="shipped"),
            pytest.param(
                ProductReleaseEvidence.SHIPPED_CHANGELOG, None, id="changelog"
            ),
        ],
    )
    async def test_unit_waits_for_the_ticket_lock_and_keeps_the_winner(
        self,
        world: ReleaseWorld,
        units: UnitSessions,
        evidence: ProductReleaseEvidence,
        winner_at: datetime | None,
    ) -> None:
        """A holder locks the Ticket and records evidence; the unit's first
        statement is the Ticket lock, proven waiting on the holder; after
        the holder's commit it observes the winner as a no-op."""
        _server_occurrence, bci, repositories = await _shipped_world(world)
        candidates = await _candidates(world, bci)
        waiter = await world.open_session()
        units.queued.append(waiter)
        holder = await world.open_session()
        await holder.execute(
            select(Ticket.id).where(Ticket.id == bci.ticket_id).with_for_update()
        )
        await holder.execute(
            update(TicketPackageProduct)
            .where(TicketPackageProduct.id == bci.id)
            .values(release_evidence=evidence.value, released_at=winner_at)
        )
        hook = Outcomes()

        async with repositories.client() as client:
            with SessionStatementRecorder(waiter) as recorder:
                task = world.start(
                    waiter,
                    reconcile_git_product_releases(
                        candidates,
                        client=client,
                        fetcher_name=FETCHER,
                        on_outcome=hook,
                        base_url=TEST_BASE_URL,
                    ),
                )
                await assert_lock_wait(task, waiter=waiter, blocked_by=holder)
                assert len(recorder.statements) == 1
                assert TICKET_LOCK.search(recorder.statements[0])
                await holder.commit()
                result = await asyncio.wait_for(task, timeout=WAIT)

        assert result == _summary(selected=1, no_op=1)
        assert hook.kinds == [(bci.id, "no_op")]
        assert recorder.writes() == []
        assert await release_evidence(world, bci) == evidence.value
        assert await events_of(world, bci.ticket_id) == []

    async def test_in_flight_occurrence_completes_after_resolution(
        self, world: ReleaseWorld
    ) -> None:
        server_occurrence, _bci, repositories = await _shipped_world(world)
        candidates = await _candidates(world, server_occurrence)
        await _commit(
            world,
            update(Ticket)
            .where(Ticket.id == server_occurrence.ticket_id)
            .values(status=TicketStatus.RESOLVED.value),
        )

        result = await _reconcile(world, repositories, candidates=candidates)

        assert result == _summary(selected=1, updated=1)
        assert await release_evidence(world, server_occurrence) == "advisory"


# ---------------------------------------------------------------------------
# Post-commit publication (Testing Requirement 7)
# ---------------------------------------------------------------------------


class TestPublication:
    @pytest.mark.parametrize("broker_error", [False, True], ids=["ok", "operational"])
    async def test_drain_follows_commit_close_and_hook(
        self,
        world: ReleaseWorld,
        units: UnitSessions,
        publication: Publish,
        monkeypatch: pytest.MonkeyPatch,
        broker_error: bool,
    ) -> None:
        server_occurrence, bci, repositories = await _shipped_world(world)
        register_after_release(monkeypatch)
        events: list[str] = []
        units.events = events
        hook = Outcomes(events=events)

        async def observe(_call: dict[str, Any]) -> None:
            events.append("publish")

        publication.on_call = observe
        if broker_error:
            publication.error = KombuOperationalError("fictional broker failure")

        with capture_logs() as logs:
            result = await _reconcile(
                world, repositories, server_occurrence, bci, hook=hook
            )

        assert result == _summary(selected=2, updated=2)
        assert published(publication.calls) == [
            server_occurrence.ticket_id,
            bci.ticket_id,
        ]
        assert events == ["unit", "commit", "hook:updated", "close", "publish"] * 2
        expected = [publication_failed(bci.ticket_id)] * 2 if broker_error else []
        assert [e for e in logs if e["log_level"] == "error"] == expected

    async def test_rolled_back_unit_publishes_nothing(
        self,
        world: ReleaseWorld,
        publication: Publish,
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        """Both units registered an effect; the first then fails with a
        database error and rolls back: only the committed second unit's
        Ticket is published."""
        seed = Seed(world.session, world)
        product = await seed.product(current=[SERVER])
        first = await _git(seed, await seed.ticket(), product)
        second = await _git(seed, await seed.ticket(), product)
        await seed.commit()
        assert first.cve_id is not None
        assert second.cve_id is not None
        repositories = ProductServer()
        repositories.add(
            SERVER,
            updateinfo=updates(security(ADVISORY_ID, first.cve_id, second.cve_id)),
        )
        registered = register_after_release(monkeypatch)
        original = package_service.record_product_release

        async def failing(db: AsyncSession, **kwargs: Any) -> Any:
            result = await original(db, **kwargs)
            if kwargs["ticket_package_product_id"] == first.id:
                raise OperationalError("UPDATE", None, Exception("fictional"))
            return result

        monkeypatch.setattr(package_service, "record_product_release", failing)

        result = await _reconcile(world, repositories, first, second)

        assert result == _summary(selected=2, updated=1, failed=1)
        assert registered == [first.ticket_id, second.ticket_id]
        assert published(publication.calls) == [second.ticket_id]
        assert await release_evidence(world, first) is None
        assert await events_of(world, first.ticket_id) == []

    async def test_non_operational_publication_exception_propagates(
        self,
        world: ReleaseWorld,
        publication: Publish,
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        server_occurrence, bci, repositories = await _shipped_world(world)
        register_after_release(monkeypatch)
        publication.error = RuntimeError("fictional bug")

        with pytest.raises(RuntimeError):
            await _reconcile(world, repositories, server_occurrence, bci)

        assert await release_evidence(world, server_occurrence) == "advisory"
        assert await release_evidence(world, bci) is None
