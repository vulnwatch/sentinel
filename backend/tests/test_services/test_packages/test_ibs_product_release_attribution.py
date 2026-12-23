"""Tests for the advisories of a Product that ships two versions of one
source package, through the whole IBS Product release reconciliation boundary
(backend/app/services/packages/ibs_product_release.py:
`load_product_release_candidates()`, `reconcile_ibs_product_releases()`, and
`_release_occurrence()`), a regression test of issue #1526: an occurrence
recorded the advisory of the other codestream.

Owning specification: docs/features/packages/ibs-product-release-detection.md
(Repository Traversal; Issued time; Advisory Attribution; Track Source steps
3 and 4; Accepted Limitations, Moved package and Advisory of neither track;
Local mutation and concurrency step 2; Irreversibility, Audit, and
Observability; Error Handling; Testing Requirements).

The attribution itself is covered by `test_ibs_product_track_evidence.py`,
the collection of candidate advisories by
`test_ibs_product_download_traversal.py`, and the multi-track selection by
`test_ibs_product_release.py`. The shared setup is the one that the module
docstring of `test_ibs_product_release_ibs_stage.py` describes.

The scenario: one Product has `example` below `OLDER` and `NEWER`, each
codestream released one build of its own version to the Product's repository
(`OLDER_RPM`, `NEWER_RPM`), and the candidates come from the real selection.
The live scenario uses the public `gnutls` names of the sanitized captures
`updateinfo_two_versions` and `buildresult_two_versions_*`. All other data is
fictional.
"""

from __future__ import annotations

from collections.abc import AsyncIterator, Awaitable, Callable
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Any, Final

import pytest
from sqlalchemy.exc import OperationalError
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker
from structlog.testing import capture_logs

from app.config import settings
from app.core.enums import WorkflowType
from app.models.ticket import Ticket
from app.services import package_service, task_publication
from app.services.packages.ibs_product_release import (
    ProductReleaseCandidate,
    load_product_release_candidates,
)
from tests.support import ibs_product_release_api as live
from tests.support.ibs_api import status_response as ibs_status
from tests.support.ibs_api import xml_response as ibs_xml
from tests.support.ibs_download import (
    TEST_BASE_URL,
    DownloadServer,
    advisory,
    artifact,
    load_updateinfo_fixture,
    source_package,
)
from tests.support.ibs_product_release import (
    ISSUED_AT,
    OCCURRENCE_FAILED,
    OTHER_REPOSITORY,
    PACKAGE,
    REPOSITORY,
    REPOSITORY_FAILED,
    Occurrence,
    Publish,
    ReleaseWorld,
    Seed,
    UnitSessions,
    between_phases,
    install_units,
    logged,
    matching,
    occurrence_failed,
    occurrence_stale,
    reconcile_from,
    release_evidence,
    released_at,
    released_events,
    repository,
    run_completed,
    status_response,
    summary,
)
from tests.support.ibs_product_track import (
    INCIDENT_BASE,
    REQUEST_BASE,
    IBSClients,
    ProductIBS,
    Release,
    build_result_document,
    install_product_ibs,
    record_ibs_clients,
)
from tests.support.ticket_mutations import EVAL

pytestmark = pytest.mark.integration

Factory = Callable[[], Awaitable[AsyncSession]]

OLDER: Final = "SUSE:SLE-15-SP3:Update"
NEWER: Final = "SUSE:SLE-15-SP7:Update"
OLDER_RPM: Final = f"{PACKAGE}-1.0-150300.1.1.src.rpm"
NEWER_RPM: Final = f"{PACKAGE}-2.0-150700.1.1.src.rpm"
OLDER_ID: Final = "SUSE-SU-2099:0002-1"
NEWER_ID: Final = "SUSE-SU-2099:0001-1"

FIRST: Final = 1_700_000_000
SECOND: Final = 1_700_086_400

ACCEPTED_OLDER: Final = datetime(2025, 3, 2, 8, 0, tzinfo=UTC)
ACCEPTED_NEWER: Final = datetime(2025, 3, 1, 8, 0, tzinfo=UTC)

TRACK_SOURCE_FAILED: Final = "ibs_product_release_track_source_failed"


@pytest.fixture(autouse=True)
def configured_base(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(settings, "ibs_download_base_url", TEST_BASE_URL)


@pytest.fixture(autouse=True)
def clock(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(package_service, "_utc_today", lambda: EVAL)


@pytest.fixture(autouse=True)
def ibs(monkeypatch: pytest.MonkeyPatch) -> ProductIBS:
    return install_product_ibs(monkeypatch)


@pytest.fixture(autouse=True)
def publication(monkeypatch: pytest.MonkeyPatch) -> Publish:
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
def clients(monkeypatch: pytest.MonkeyPatch) -> IBSClients:
    return record_ibs_clients(monkeypatch)


@pytest.fixture
async def world(db_session_factory: Factory) -> AsyncIterator[ReleaseWorld]:
    created = ReleaseWorld(db_session_factory, await db_session_factory())
    try:
        yield created
    finally:
        await created.cleanup()


# ---------------------------------------------------------------------------
# The two-version Product
# ---------------------------------------------------------------------------


@dataclass
class TwoVersions:
    """The two occurrences of one Product and its Ticket CVE."""

    ticket: Ticket
    cve: str
    older: Occurrence
    newer: Occurrence


async def _two_versions(world: ReleaseWorld) -> TwoVersions:
    seed = Seed(world.session, world)
    ticket = await seed.ticket()
    product = await seed.product(current=(REPOSITORY,))
    older = await seed.occurrence(ticket, product, reference=OLDER)
    sibling = await seed.occurrence(ticket, product, reference=NEWER)
    await seed.commit()
    assert older.cve_id is not None
    return TwoVersions(ticket, older.cve_id, older, sibling)


def _script(ibs: ProductIBS, cve: str, *, older_has_cve: bool = True) -> None:
    """Each codestream released its own version to the Product's repository;
    the current source and the release of `OLDER` carry the CVE only when
    `older_has_cve`."""
    for codestream, number, accepted, rpm, cves in (
        (OLDER, 2, ACCEPTED_OLDER, OLDER_RPM, (cve,) if older_has_cve else ()),
        (NEWER, 1, ACCEPTED_NEWER, NEWER_RPM, (cve,)),
    ):
        release = Release(
            REQUEST_BASE + number,
            accepted,
            (REPOSITORY,),
            PACKAGE,
            codestream=codestream,
        )
        ibs.track(PACKAGE, [(release, cves)], current=cves, codestream=codestream)
        ibs.build_results(codestream, {release.release_package: [rpm]})


def _advisory(advisory_id: str, cve: str, issued: int, *versions: str) -> str:
    """An advisory that names the source RPM of each of `versions`."""
    entries = {
        "older": source_package(PACKAGE, version="1.0", release="150300.1.1"),
        "newer": source_package(PACKAGE, version="2.0", release="150700.1.1"),
        "third": source_package(PACKAGE, version="1.5", release="150500.1.1"),
    }
    return advisory(
        advisory_id,
        cves=[cve],
        issued=str(issued),
        packages=[entries[version] for version in versions],
    )


async def _candidates(
    world: ReleaseWorld, ticket: Ticket
) -> list[ProductReleaseCandidate]:
    """The candidates that the real selection yields for `ticket`."""
    probe = await world.probe()
    candidates = await load_product_release_candidates(probe, ticket_id=ticket.id)
    await probe.rollback()
    return candidates


def _at(seconds: int) -> datetime:
    return datetime.fromtimestamp(seconds, UTC)


def _z(seconds: int) -> str:
    """`_at(seconds)` as the `product_released` `new_value`."""
    return _at(seconds).strftime("%Y-%m-%dT%H:%M:%SZ")


async def _recorded(
    world: ReleaseWorld, occurrence: Occurrence
) -> tuple[str | None, datetime | None]:
    return (
        await release_evidence(world, occurrence),
        await released_at(world, occurrence),
    )


class TestTwoVersions:
    @pytest.mark.parametrize(
        ("older_at", "newer_at"),
        [(SECOND, FIRST), (FIRST, SECOND), (FIRST, FIRST)],
        ids=["newer-first", "older-first", "same-time"],
    )
    async def test_each_track_records_its_own_advisory(
        self, world: ReleaseWorld, ibs: ProductIBS, older_at: int, newer_at: int
    ) -> None:
        case = await _two_versions(world)
        _script(ibs, case.cve)
        server = DownloadServer()
        server.add(
            REPOSITORY,
            repository(
                _advisory(OLDER_ID, case.cve, older_at, "older"),
                _advisory(NEWER_ID, case.cve, newer_at, "newer"),
            ),
        )

        with capture_logs() as logs:
            result = await reconcile_from(server, await _candidates(world, case.ticket))

        assert result == summary(selected=2, updated=2)
        assert await _recorded(world, case.older) == ("advisory", _at(older_at))
        assert await _recorded(world, case.newer) == ("advisory", _at(newer_at))
        assert await released_events(world, case.ticket.id) == [
            case.older.released_event(_z(older_at), OLDER_ID),
            case.newer.released_event(_z(newer_at), NEWER_ID),
        ]
        assert [e for e in logs if e["event"].startswith("ibs_product_release")] == [
            run_completed(selected=2, updated=2)
        ]

    async def test_version_without_an_own_advisory_stays_unreleased(
        self, world: ReleaseWorld, ibs: ProductIBS
    ) -> None:
        """Only the newer version's advisory names the CVE, and the source of
        the older one does not contain it: no evidence, so a later run can
        still find the real release (`libvpx`, CVE-2023-44488)."""
        case = await _two_versions(world)
        _script(ibs, case.cve, older_has_cve=False)
        server = DownloadServer()
        server.add(
            REPOSITORY,
            repository(
                _advisory(OLDER_ID, "CVE-2099-99999999", FIRST, "older"),
                _advisory(NEWER_ID, case.cve, SECOND, "newer"),
            ),
        )

        first = await reconcile_from(server, await _candidates(world, case.ticket))

        assert first == summary(selected=2, updated=1, no_op=1)
        assert await _recorded(world, case.older) == (None, None)
        assert await _recorded(world, case.newer) == ("advisory", _at(SECOND))

        # The fix of the older version is published: its sibling is already
        # released and still makes the occurrence a multi-track one.
        later = SECOND + 86_400
        server.add(
            REPOSITORY,
            repository(
                _advisory(NEWER_ID, case.cve, SECOND, "newer"),
                _advisory("SUSE-SU-2099:0003-1", case.cve, later, "older"),
            ),
        )

        second = await reconcile_from(server, await _candidates(world, case.ticket))

        assert second == summary(selected=1, updated=1)
        assert await _recorded(world, case.older) == ("advisory", _at(later))

    async def test_one_advisory_naming_both_versions_releases_both(
        self, world: ReleaseWorld, ibs: ProductIBS
    ) -> None:
        case = await _two_versions(world)
        _script(ibs, case.cve)
        server = DownloadServer()
        server.add(
            REPOSITORY,
            repository(_advisory(OLDER_ID, case.cve, FIRST, "older", "newer")),
        )

        result = await reconcile_from(server, await _candidates(world, case.ticket))

        assert result == summary(selected=2, updated=2)
        assert await _recorded(world, case.older) == ("advisory", _at(FIRST))
        assert await _recorded(world, case.newer) == ("advisory", _at(FIRST))

    async def test_advisory_of_neither_track_leaves_the_ibs_evidence(
        self, world: ReleaseWorld, ibs: ProductIBS
    ) -> None:
        """Accepted Limitations, Advisory of neither track."""
        case = await _two_versions(world)
        _script(ibs, case.cve)
        server = DownloadServer()
        server.add(
            REPOSITORY, repository(_advisory(OLDER_ID, case.cve, FIRST, "third"))
        )

        result = await reconcile_from(server, await _candidates(world, case.ticket))

        assert result == summary(selected=2, updated=2)
        assert await _recorded(world, case.older) == ("track_release", ACCEPTED_OLDER)
        assert await _recorded(world, case.newer) == ("track_release", ACCEPTED_NEWER)


class TestMovedPackage:
    async def test_single_track_keeps_the_advisory_of_the_earlier_codestream(
        self, world: ReleaseWorld, ibs: ProductIBS, clients: IBSClients
    ) -> None:
        """A version bump moved the package from `OLDER` to `NEWER`, the only
        track of the Product: the earlier codestream's advisory is the fix
        that the Product received, recorded without an IBS request
        (`cloud-init`, CVE-2022-2084)."""
        seed = Seed(world.session, world)
        ticket = await seed.ticket()
        occurrence = await seed.occurrence(
            ticket, await seed.product(current=(REPOSITORY,)), reference=NEWER
        )
        await seed.commit()
        assert occurrence.cve_id is not None
        _script(ibs, occurrence.cve_id)
        server = DownloadServer()
        server.add(
            REPOSITORY,
            repository(_advisory(OLDER_ID, occurrence.cve_id, FIRST, "older")),
        )

        result = await reconcile_from(server, await _candidates(world, ticket))

        assert result == summary(selected=1, updated=1)
        assert await _recorded(world, occurrence) == ("advisory", _at(FIRST))
        assert ibs.served == []
        assert clients.created == []


class TestFailures:
    async def test_failed_build_results_fail_only_the_occurrences_of_the_track(
        self, world: ReleaseWorld, ibs: ProductIBS
    ) -> None:
        """No evidence from the name alone while IBS cannot attribute the
        advisory; the next run records it."""
        case = await _two_versions(world)
        _script(ibs, case.cve)
        package = f"{PACKAGE}.{INCIDENT_BASE + 2}"
        ibs.build_responder(OLDER, [package], ibs_status(503))
        server = DownloadServer()
        server.add(
            REPOSITORY,
            repository(
                _advisory(OLDER_ID, case.cve, SECOND, "older"),
                _advisory(NEWER_ID, case.cve, FIRST, "newer"),
            ),
        )

        with capture_logs() as logs:
            result = await reconcile_from(server, await _candidates(world, case.ticket))

        assert result == summary(selected=2, updated=1, failed=1)
        assert await _recorded(world, case.older) == (None, None)
        assert logged(logs, OCCURRENCE_FAILED) == [
            occurrence_failed(case.older, None, "http_status")
        ]
        [failed] = logged(logs, TRACK_SOURCE_FAILED)
        assert (failed["codestream"], failed["affected_occurrence_count"]) == (OLDER, 1)

        ibs.build_responder(
            OLDER, [package], ibs_xml(_build_result(OLDER, package, OLDER_RPM))
        )
        again = await reconcile_from(server, await _candidates(world, case.ticket))

        assert again == summary(selected=1, updated=1)
        assert await _recorded(world, case.older) == ("advisory", _at(SECOND))

    async def test_incomplete_repository_after_a_foreign_advisory(
        self, world: ReleaseWorld, ibs: ProductIBS
    ) -> None:
        """The first repository holds only the newer version's advisory and
        the next one fails: the newer occurrence is decided, the older one
        fails with the repository, although its track release would release
        it, and no track-source event is logged for it."""
        seed = Seed(world.session, world)
        ticket = await seed.ticket()
        product = await seed.product(current=(REPOSITORY, OTHER_REPOSITORY))
        older = await seed.occurrence(ticket, product, reference=OLDER)
        newer = await seed.occurrence(ticket, product, reference=NEWER)
        await seed.commit()
        assert older.cve_id is not None
        _script(ibs, older.cve_id)
        server = DownloadServer()
        server.add(
            REPOSITORY, repository(_advisory(NEWER_ID, older.cve_id, FIRST, "newer"))
        )
        server.script(server.repomd_url(OTHER_REPOSITORY), status_response(403))

        with capture_logs() as logs:
            result = await reconcile_from(server, await _candidates(world, ticket))

        assert result == summary(selected=2, updated=1, failed=1)
        assert await _recorded(world, newer) == ("advisory", _at(FIRST))
        assert await _recorded(world, older) == (None, None)
        assert logged(logs, OCCURRENCE_FAILED) == [
            occurrence_failed(older, OTHER_REPOSITORY, "http_status")
        ]
        assert logged(logs, TRACK_SOURCE_FAILED) == []
        [failed] = logged(logs, REPOSITORY_FAILED)
        assert failed["repository"] == OTHER_REPOSITORY

    async def test_database_error_names_the_repository_of_the_attributed_advisory(
        self, world: ReleaseWorld, ibs: ProductIBS, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """As for a match of the advisory stage; the sibling still commits."""
        case = await _two_versions(world)
        _script(ibs, case.cve)
        server = DownloadServer()
        server.add(
            REPOSITORY,
            repository(_advisory(OLDER_ID, case.cve, FIRST, "older", "newer")),
        )
        original = package_service.record_product_release

        async def failing(db: AsyncSession, **kwargs: Any) -> Any:
            result = await original(db, **kwargs)
            if kwargs["ticket_package_product_id"] == case.older.id:
                raise OperationalError("UPDATE", None, Exception("fictional"))
            return result

        monkeypatch.setattr(package_service, "record_product_release", failing)

        with capture_logs() as logs:
            result = await reconcile_from(server, await _candidates(world, case.ticket))

        assert result == summary(selected=2, updated=1, failed=1)
        assert logged(logs, OCCURRENCE_FAILED) == [
            occurrence_failed(case.older, REPOSITORY, "database")
        ]
        assert await released_events(world, case.ticket.id) == [
            case.newer.released_event(_z(FIRST), OLDER_ID)
        ]


class TestSiblingAddedDuringTheRun:
    @pytest.mark.parametrize("sibling", ["ibs", "git", "other-product"])
    async def test_name_match_is_stale_once_the_product_has_a_sibling(
        self,
        world: ReleaseWorld,
        monkeypatch: pytest.MonkeyPatch,
        sibling: str,
    ) -> None:
        """Package resolution adds a second track between the repository I/O
        and the unit: an IBS track with the same Product makes the name match
        stale; a Git track, or an IBS track with another Product, does
        not."""
        seed = Seed(world.session, world)
        ticket = await seed.ticket()
        product = await seed.product(current=(REPOSITORY,))
        occurrence = await seed.occurrence(ticket, product, reference=OLDER)
        other = await seed.product() if sibling == "other-product" else product
        await seed.commit()
        candidates = await _candidates(world, ticket)
        assert [c.multi_track for c in candidates] == [False]
        server = DownloadServer()
        server.add(REPOSITORY, repository(matching(occurrence.cve_id)))

        async def resolve() -> None:
            if sibling == "git":
                await seed.occurrence(ticket, other, workflow=WorkflowType.GIT)
            else:
                await seed.occurrence(ticket, other, reference=NEWER)
            await seed.commit()

        between_phases(monkeypatch, resolve)

        with capture_logs() as logs:
            result = await reconcile_from(server, candidates)

        if sibling == "ibs":
            assert result == summary(selected=1, no_op=1)
            assert logs == [
                occurrence_stale(occurrence, "scope_changed"),
                run_completed(selected=1, no_op=1),
            ]
            assert await _recorded(world, occurrence) == (None, None)
            assert await released_events(world, ticket.id) == []
        else:
            assert result == summary(selected=1, updated=1)
            assert await _recorded(world, occurrence) == ("advisory", ISSUED_AT)


# ---------------------------------------------------------------------------
# Live captures (External Contract Verification Status)
# ---------------------------------------------------------------------------


def _build_result(codestream: str, package: str, source_rpm: str) -> bytes:
    return build_result_document(
        codestream,
        f'<binarylist package="{package}">'
        f'<binary filename="{source_rpm}" size="1" mtime="1"/></binarylist>',
    )


class TestLiveCaptures:
    async def test_each_gnutls_track_records_its_own_advisory(
        self, world: ReleaseWorld, ibs: ProductIBS
    ) -> None:
        """SLES 12 SP5 LTSS Extended Security ships `gnutls` 3.3.27 and
        3.4.17: with the live advisories and build results, each track of
        CVE-2026-42011 records the advisory of its own version, 99 seconds
        apart. History and requests are scripted around the captures."""
        cve = "CVE-2026-42011"
        seed = Seed(world.session, world)
        ticket = await seed.ticket(cve_id=cve)
        product = await seed.product(current=(REPOSITORY,))
        occurrences = {}
        for name, build in live.TWO_VERSIONS_BUILD_RESULTS.items():
            codestream, release_package, _ = build
            incident = int(release_package.rpartition(".")[2])
            release = Release(
                REQUEST_BASE + incident,
                ACCEPTED_OLDER,
                (REPOSITORY,),
                live.TWO_VERSIONS_PACKAGE,
                codestream=codestream,
                incident=incident,
            )
            ibs.track(
                live.TWO_VERSIONS_PACKAGE,
                [(release, (cve,))],
                current=(cve,),
                codestream=codestream,
            )
            live.serve_product_release_fixture(ibs.server, name)
            occurrences[name] = await seed.occurrence(
                ticket,
                product,
                package_name=live.TWO_VERSIONS_PACKAGE,
                reference=codestream,
            )
        await seed.commit()
        server = DownloadServer()
        server.add(
            REPOSITORY,
            artifact(load_updateinfo_fixture("two_versions"), timestamp=1_797_947_779),
        )

        result = await reconcile_from(server, await _candidates(world, ticket))

        assert result == summary(selected=2, updated=2)
        older = occurrences["buildresult_two_versions_older"]
        newer = occurrences["buildresult_two_versions_newer"]
        prefix = "SUSE-SLE-SERVER-12-SP5-LTSS-EXTENDED-SECURITY-2026"
        assert await released_events(world, ticket.id) == [
            older.released_event("2026-07-13T17:51:19Z", f"{prefix}-2924"),
            newer.released_event("2026-07-13T17:49:40Z", f"{prefix}-2923"),
        ]
