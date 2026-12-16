"""Tests for the IBS stage of the IBS Product release reconciliation boundary
(backend/app/services/packages/ibs_product_release.py:
`reconcile_ibs_product_releases()` and `_release_occurrence()` with
`track_release`, `product_ga`, and `codestream_ga` evidence): the evidence
order, the recorded evidence, per-track-source transactions, the
invocation's `IBSClient`, IBS failures and their logs, races, cross-run
state, the request delay across both stages, the Product GA evidence of
pool repositories (recording, pool failure logs, spacing, and the pool
boundary), and one contract test over the sanitized live IBS fixtures.

Owning specifications:

- docs/features/packages/ibs-product-release-detection.md (Release
  Evidence: the advisory evidence first, IBS evidence only after a complete
  advisory no-match, never after an incomplete repository, advisory
  precedence; Track Release Evidence: Applicability (Product repositories
  include historical associations), Track Source step 1, Track Release
  Decision, Codestream GA Evidence, IBS Evidence Outcomes, Reuse and Cost
  (no result retained across invocations); Reconciliation Boundary and its
  Local mutation and concurrency (two stages; track sources in ascending
  code-point order of codestream and package; the transactions of a track
  source before the next track source's IBS I/O; locked reload,
  concurrent no-op, stale no-op); Product GA Evidence (Pool Repositories,
  Pool Builds: one repository-level log per failed pool and invocation,
  never a track-source-level one); Irreversibility, Audit, and
  Observability (one `product_released` event with the release request
  number or GA project; the repository, track source, and occurrence
  events; bounded logs); Fetcher: Algorithm step 4 (one `IBSClient` per
  invocation, closed on every outcome; pool examinations over the
  anonymous download client), Request Delay, Error Handling (missing
  credentials; a failed pool names itself as the occurrence's
  `repository`); Testing Requirements; External Contract Verification
  Status).
- docs/features/packages/package-service.md (`record_product_release()`).
- docs/features/tickets/ticket-audit-log.md (`product_released` detail
  contract: `release_request_number` or `ga_project`, `new_value` NULL for
  `codestream_ga`).
- docs/features/platform/testing-strategy.md (Concurrency Testing and
  Lock-Wait Observation; Audit Trail Testing).

The IBS evaluation itself (`IBSTrackEvidence`, `decide_track_release()`)
is covered exhaustively by `test_ibs_product_track_evidence.py`; the
advisory stage by `test_ibs_product_release.py` and
`test_ibs_product_release_races.py`, whose module docstrings describe the
shared setup: a `ReleaseWorld` with explicit teardown, `UnitSessions`
replacing the boundary's `async_session_factory`, a
`task_publication.publish_task` recorder, and the fake download server
under `TEST_BASE_URL` (every repository that a test does not register
answers HTTP 404, a complete advisory no-match). The IBS API is the
scripted, authenticating fake of `tests/support/ibs_product_track.py`
behind every `IBSClient` the boundary creates (`ProductIBS`; by default
every `example`/`example-libs` occurrence below `IBS_REFERENCE` completes
without evidence), and `record_ibs_clients()` replaces the boundary's
`IBSClient` by a recording subclass where a test counts instances.
Concurrent changes after the IBS I/O of a track source and before its
units are committed by an independent session from a wrapper of
`IBSTrackEvidence.evaluate`. Pool repositories are served by the fake
pool server of `tests/support/ibs_pool.py` behind the same anonymous
download client (`Repositories`); an unregistered pool answers HTTP 404, a
pool that ships nothing. The live-chain test routes the sanitized
captures of `tests/support/ibs_product_release_api.py` (public CVE,
project, and repository names as served; fictional request numbers and
checksums). All other data is fictional.
"""

from __future__ import annotations

import asyncio
import re
from collections.abc import AsyncIterator, Awaitable, Callable, Mapping, Sequence
from dataclasses import dataclass, field
from datetime import UTC, datetime
from types import SimpleNamespace
from typing import Any, Final

import httpx
import pytest
from celery.exceptions import SoftTimeLimitExceeded
from sqlalchemy import update
from sqlalchemy.exc import OperationalError
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker
from structlog.testing import capture_logs

from app.config import settings
from app.core.enums import ProductReleaseEvidence, TicketStatus
from app.models.ticket import Ticket
from app.models.ticket_package_track import TicketPackageTrack
from app.services import package_service, task_publication
from app.services.packages import ibs_product_download
from app.services.packages.ibs_product_release import (
    ProductReleaseCandidate,
    ProductReleaseSummary,
    load_product_release_candidates,
    reconcile_ibs_product_releases,
)
from app.services.packages.ibs_product_track_evidence import IBSTrackEvidence
from tests.support import ibs_product_release_api as live
from tests.support.database import assert_lock_wait
from tests.support.ibs_api import Responder, status_response, xml_response
from tests.support.ibs_download import TEST_BASE_URL, Artifact, DownloadServer
from tests.support.ibs_download import xml_response as download_xml
from tests.support.ibs_pool import (
    PoolServer,
    binary_entry,
    pool_artifact,
    primary_document,
)
from tests.support.ibs_product_release import (
    FETCHER,
    HISTORICAL_REPOSITORY,
    IBS_REFERENCE,
    ISSUED_AT,
    OCCURRENCE_FAILED,
    OTHER_ADVISORY_ID,
    OTHER_REPOSITORY,
    PACKAGE,
    REPOSITORY,
    REPOSITORY_FAILED,
    RUN_COMPLETED,
    SIBLING_PACKAGE,
    WAIT,
    Occurrence,
    Outcomes,
    Publish,
    ReleaseWorld,
    Seed,
    UnitSessions,
    between_phases,
    events_of,
    install_units,
    logged,
    matching,
    occurrence_failed,
    occurrence_stale,
    recording_client,
    release_evidence,
    released_at,
    released_events,
    repository,
    run_completed,
    summary,
)
from tests.support.ibs_product_release import status_response as download_status
from tests.support.ibs_product_track import (
    CURRENT,
    GA_PROJECT,
    REQUEST_BASE,
    IBSClients,
    ProductIBS,
    Release,
    install_negative_ibs,
    install_product_ibs,
    record_ibs_clients,
)
from tests.support.ibs_track_release import raising
from tests.support.suse_cvss_races import SessionStatementRecorder
from tests.support.ticket_mutations import EVAL, ignore_reason_for

pytestmark = pytest.mark.integration

Factory = Callable[[], Awaitable[AsyncSession]]

OTHER_CODESTREAM: Final = "SUSE:SLE-15-SP7:Update"
UPPERCASE_PACKAGE: Final = "Example-tools"
"""Sorts before `example` by code point, after it case-insensitively."""

UNREACHED_REPOSITORY: Final = "SUSE:Updates:SLE-Example:Other:x86_64"
"""A release target that is no repository of any seeded Product."""

TRACK_SOURCE_FAILED: Final = "ibs_product_release_track_source_failed"

WINNER_AT: Final = datetime(2024, 1, 2, 3, 4, 5, tzinfo=UTC)
WINNER_Z: Final = "2024-01-02T03:04:05Z"

MARKER: Final = "fictional-private-marker"
"""Fictional sensitive upstream text that must never reach a log."""

TICKET_LOCK: Final = re.compile(r"\bFROM ticket\b.*FOR UPDATE\s*$", re.DOTALL)


@pytest.fixture(autouse=True)
def configured_base(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(settings, "ibs_download_base_url", TEST_BASE_URL)


@pytest.fixture(autouse=True)
def clock(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(package_service, "_utc_today", lambda: EVAL)


@pytest.fixture(autouse=True)
def ibs(monkeypatch: pytest.MonkeyPatch) -> ProductIBS:
    """Every `example`/`example-libs` occurrence below `IBS_REFERENCE`
    completes without evidence unless a test scripts more."""
    return install_negative_ibs(monkeypatch)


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
# Builders and helpers
# ---------------------------------------------------------------------------


def accepted_at(n: int) -> datetime:
    """The fictional acceptance time of release request offset `n`."""
    return datetime(2025, 2, n, 8, 30, n, tzinfo=UTC)


def accepted_z(n: int) -> str:
    """`accepted_at(n)` as the `product_released` `new_value`."""
    return f"2025-02-{n:02d}T08:30:{n:02d}Z"


def rr(
    n: int,
    *targets: str,
    package: str = PACKAGE,
    codestream: str = IBS_REFERENCE,
) -> Release:
    """Release request `REQUEST_BASE + n` of `package` into `codestream`,
    accepted at `accepted_at(n)`, whose patchinfo reaches `targets`."""
    return Release(
        REQUEST_BASE + n, accepted_at(n), targets, package, codestream=codestream
    )


async def _seeded(
    world: ReleaseWorld,
    count: int = 1,
    *,
    package_name: str = PACKAGE,
    reference: str = IBS_REFERENCE,
    current: Sequence[str] = (REPOSITORY,),
    historical: Sequence[str] = (),
) -> list[Occurrence]:
    """`count` committed occurrences of `package_name` below `reference`,
    each below its own `Analysis` Ticket (own CVE) and Product, in
    occurrence-ID order."""
    seed = Seed(world.session, world)
    created = []
    for _ in range(count):
        ticket = await seed.ticket()
        product = await seed.product(current=current, historical=historical)
        created.append(
            await seed.occurrence(
                ticket, product, package_name=package_name, reference=reference
            )
        )
    await seed.commit()
    return sorted(created, key=lambda occurrence: occurrence.id)


def _cve(occurrence: Occurrence) -> str:
    assert occurrence.cve_id is not None
    return occurrence.cve_id


async def _reconcile(
    server: DownloadServer,
    candidates: Sequence[ProductReleaseCandidate],
    hook: Outcomes | None = None,
    *,
    request_delay: float = 0.0,
) -> ProductReleaseSummary:
    async with server.client() as client:
        return await reconcile_ibs_product_releases(
            candidates,
            client=client,
            fetcher_name=FETCHER,
            on_outcome=hook,
            request_delay=request_delay,
        )


def track_source_failed(
    codestream: str, package: str, count: int, reason_category: str
) -> dict[str, Any]:
    entry: dict[str, Any] = {
        "event": TRACK_SOURCE_FAILED,
        "log_level": "warning",
        "package_name": package,
        "affected_occurrence_count": count,
        "reason_category": reason_category,
    }
    # Only a `SUSE:` project: an IBS name in that namespace.
    if codestream.startswith("SUSE:") and " " not in codestream:
        entry["codestream"] = codestream
    return entry


def _own(logs: Sequence[Mapping[str, Any]]) -> list[Mapping[str, Any]]:
    """The detector's own events, in order."""
    return [e for e in logs if str(e["event"]).startswith("ibs_product_release_")]


def _ibs_requests_inside_units(events: Sequence[str]) -> list[str]:
    """Every external request or wait recorded between a `unit` and its
    `close`."""
    inside: list[str] = []
    open_unit = False
    for event in events:
        if event == "unit":
            open_unit = True
        elif event == "close":
            open_unit = False
        elif open_unit and (event.startswith("ibs:") or event in {"http", "sleep"}):
            inside.append(event)
    return inside


def after_ibs_io(
    monkeypatch: pytest.MonkeyPatch, action: Callable[[], Awaitable[None]]
) -> None:
    """Run `action` after each track source's IBS I/O returned and before
    its first unit."""
    original = IBSTrackEvidence.evaluate

    async def evaluate(
        self: IBSTrackEvidence, codestream: str, package: str, occurrences: Any
    ) -> Any:
        outcomes = await original(self, codestream, package, occurrences)
        await action()
        return outcomes

    monkeypatch.setattr(IBSTrackEvidence, "evaluate", evaluate)


async def _commit(world: ReleaseWorld, *statements: Any) -> None:
    session = await world.open_session()
    for statement in statements:
        await session.execute(statement)
    await session.commit()


def _script_evidence(ibs: ProductIBS, occurrence: Occurrence, kind: str) -> None:
    """`track_release` of `rr(1)` or `codestream_ga` of `GA_PROJECT` for
    `occurrence` below `IBS_REFERENCE`, reaching `REPOSITORY`."""
    cve = _cve(occurrence)
    ibs.track(
        occurrence.package_name,
        [(rr(1, REPOSITORY, package=occurrence.package_name), (cve,))],
        current=(cve,),
    )
    if kind == "codestream_ga":
        ibs.ga(occurrence.package_name, cve)


EVIDENCE_KINDS: Final = ["track_release", "codestream_ga"]


# ---------------------------------------------------------------------------
# 1. Evidence order (Release Evidence)
# ---------------------------------------------------------------------------


class TestEvidenceOrder:
    async def test_advisory_match_makes_no_ibs_request(
        self, world: ReleaseWorld, ibs: ProductIBS, clients: IBSClients
    ) -> None:
        (occurrence,) = await _seeded(world)
        server = DownloadServer()
        server.add(REPOSITORY, repository(matching(occurrence.cve_id)))

        result = await _reconcile(server, [occurrence.candidate()])

        assert result == summary(selected=1, updated=1)
        assert ibs.served == []
        assert ibs.server.requests == []
        assert clients.created == []
        assert await release_evidence(world, occurrence) == "advisory"

    @pytest.mark.parametrize(
        "case", ["absent", "no-updateinfo", "other-cve", "historical-no-match"]
    )
    async def test_complete_advisory_no_match_reaches_the_ibs_stage(
        self,
        world: ReleaseWorld,
        ibs: ProductIBS,
        clients: IBSClients,
        case: str,
    ) -> None:
        (occurrence,) = await _seeded(
            world, current=(REPOSITORY,), historical=(HISTORICAL_REPOSITORY,)
        )
        server = DownloadServer()
        if case == "no-updateinfo":
            server.add(REPOSITORY, None)
        elif case == "other-cve":
            server.add(REPOSITORY, repository(matching("CVE-2099-99999999")))
        elif case == "historical-no-match":
            server.add(HISTORICAL_REPOSITORY, repository(matching("CVE-2099-99999999")))
        hook = Outcomes()

        result = await _reconcile(
            server,
            [
                occurrence.candidate(
                    current=(REPOSITORY,), historical=(HISTORICAL_REPOSITORY,)
                )
            ],
            hook,
        )

        assert result == summary(selected=1, no_op=1)
        assert hook.kinds == [(occurrence.id, "no_op")]
        # Track Source steps 2 and 4: source info, then the current state
        # without the Ticket CVE.
        assert [served.kind for served in ibs.served] == ["source", "diff"]
        assert len(clients.created) == 1
        assert clients.closed == clients.created
        assert await release_evidence(world, occurrence) is None
        assert await events_of(world, occurrence.ticket_id) == []

    async def test_incomplete_repository_fails_without_ibs_evaluation(
        self,
        world: ReleaseWorld,
        ibs: ProductIBS,
        clients: IBSClients,
        units: UnitSessions,
    ) -> None:
        """The IBS evidence would release the occurrence, but its current
        repository answered 403: it fails naming that repository and gets no
        IBS request."""
        (occurrence,) = await _seeded(world)
        _script_evidence(ibs, occurrence, "track_release")
        server = DownloadServer()
        server.script(
            server.repomd_url(REPOSITORY),
            download_status(403),
        )
        hook = Outcomes()

        with capture_logs() as logs:
            result = await _reconcile(server, [occurrence.candidate()], hook)

        assert result == summary(selected=1, failed=1)
        assert hook.kinds == [(occurrence.id, "failed")]
        assert ibs.served == []
        assert ibs.server.requests == []
        assert clients.created == []
        assert units.sessions == []
        assert logged(logs, OCCURRENCE_FAILED) == [
            occurrence_failed(occurrence, REPOSITORY, "http_status")
        ]
        assert logged(logs, TRACK_SOURCE_FAILED) == []
        assert await release_evidence(world, occurrence) is None

    async def test_advisory_takes_precedence_over_an_earlier_track_release(
        self, world: ReleaseWorld, ibs: ProductIBS, clients: IBSClients
    ) -> None:
        """A track release accepted years before the advisory's issued time
        reached the Product: the advisory and its issued time are recorded,
        and the track release is never read."""
        (occurrence,) = await _seeded(world)
        cve = _cve(occurrence)
        early = Release(
            REQUEST_BASE + 1,
            datetime(2020, 1, 1, tzinfo=UTC),
            (REPOSITORY,),
            PACKAGE,
        )
        ibs.track(PACKAGE, [(early, (cve,))], current=(cve,))
        server = DownloadServer()
        server.add(REPOSITORY, repository(matching(cve)))

        result = await _reconcile(server, [occurrence.candidate()])

        assert result == summary(selected=1, updated=1)
        assert ibs.served == []
        assert clients.created == []
        assert await release_evidence(world, occurrence) == "advisory"
        assert await released_at(world, occurrence) == ISSUED_AT
        assert await events_of(world, occurrence.ticket_id) == [
            occurrence.released_event()
        ]


# ---------------------------------------------------------------------------
# 2. Recorded evidence (Track Release Decision; Codestream GA Evidence)
# ---------------------------------------------------------------------------


class TestRecordedEvidence:
    async def test_track_release_records_the_start_of_the_latest_unbroken_run(
        self, world: ReleaseWorld, ibs: ProductIBS, units: UnitSessions
    ) -> None:
        """Revisions: 1 reached the Product without the CVE, 2 and 4 with
        it, 3 reached only another repository without it. `J` = 1, 2, 4;
        the latest unbroken run starts at 2: its request and acceptance
        time are recorded."""
        (occurrence,) = await _seeded(world)
        cve = _cve(occurrence)
        ibs.track(
            PACKAGE,
            [
                (rr(1, REPOSITORY), ()),
                (rr(2, REPOSITORY), (cve,)),
                (rr(3, UNREACHED_REPOSITORY), ()),
                (rr(4, REPOSITORY), (cve,)),
            ],
            current=(cve,),
        )
        hook = Outcomes()

        with capture_logs() as logs:
            result = await _reconcile(DownloadServer(), [occurrence.candidate()], hook)

        assert result == summary(selected=1, updated=1)
        assert hook.kinds == [(occurrence.id, "updated")]
        assert await release_evidence(world, occurrence) == "track_release"
        assert await released_at(world, occurrence) == accepted_at(2)
        assert await events_of(world, occurrence.ticket_id) == [
            occurrence.track_released_event(accepted_z(2), REQUEST_BASE + 2)
        ]
        assert len(units.sessions) == 1
        assert units.closed == units.sessions
        assert _own(logs) == [run_completed(selected=1, updated=1)]

    async def test_codestream_ga_records_the_ga_project_without_time(
        self, world: ReleaseWorld, ibs: ProductIBS, units: UnitSessions
    ) -> None:
        """The Product's only build carries the CVE and the locked GA
        project's own package contains it: `codestream_ga`, `released_at`
        NULL, and the GA project as audit context."""
        (occurrence,) = await _seeded(world)
        _script_evidence(ibs, occurrence, "codestream_ga")
        hook = Outcomes()

        with capture_logs() as logs:
            result = await _reconcile(DownloadServer(), [occurrence.candidate()], hook)

        assert result == summary(selected=1, updated=1)
        assert hook.kinds == [(occurrence.id, "updated")]
        assert await release_evidence(world, occurrence) == "codestream_ga"
        assert await released_at(world, occurrence) is None
        assert await events_of(world, occurrence.ticket_id) == [
            occurrence.ga_released_event(GA_PROJECT)
        ]
        assert len(units.sessions) == 1
        assert _own(logs) == [run_completed(selected=1, updated=1)]

    async def test_release_through_a_historical_repository_association(
        self, world: ReleaseWorld, ibs: ProductIBS
    ) -> None:
        """Tiering does not apply to the Product repositories: a release
        that reached only the retained historical association reached the
        Product."""
        (occurrence,) = await _seeded(
            world, current=(OTHER_REPOSITORY,), historical=(HISTORICAL_REPOSITORY,)
        )
        cve = _cve(occurrence)
        ibs.track(PACKAGE, [(rr(5, HISTORICAL_REPOSITORY), (cve,))], current=(cve,))
        probe = await world.probe()
        candidates = await load_product_release_candidates(
            probe, ticket_id=occurrence.ticket_id
        )
        await probe.rollback()
        assert candidates == [
            occurrence.candidate(
                current=(OTHER_REPOSITORY,), historical=(HISTORICAL_REPOSITORY,)
            )
        ]

        result = await _reconcile(DownloadServer(), candidates)

        assert result == summary(selected=1, updated=1)
        assert await released_at(world, occurrence) == accepted_at(5)
        assert await released_events(world, occurrence.ticket_id) == [
            occurrence.track_released_event(accepted_z(5), REQUEST_BASE + 5)
        ]

    @pytest.mark.parametrize(
        "unqualified",
        [
            "SUSE:Updates:SLE-Example:15-SP6:x86_64:debug",
            "SUSE:Updates:SLE-Example:15-SP6:src",
            "SUSE:Updates:Ubuntu:24.04:x86_64",
            "SUSE:Products:SLE-Example:15-SP6:x86_64",
        ],
        ids=["debug", "src", "ubuntu", "products"],
    )
    async def test_release_to_an_unqualified_repository_never_reaches_the_product(
        self, world: ReleaseWorld, ibs: ProductIBS, unqualified: str
    ) -> None:
        """Applicability: the Product repositories are the qualified names;
        a Product whose only association is unqualified has none, so a
        release whose target equals that name exactly does not reach it
        (`J` is empty and the GA evidence, absent here, decides)."""
        (occurrence,) = await _seeded(world, current=(unqualified,))
        cve = _cve(occurrence)
        ibs.track(PACKAGE, [(rr(1, unqualified), (cve,))], current=(cve,))

        result = await _reconcile(
            DownloadServer(), [occurrence.candidate(current=(unqualified,))]
        )

        assert result == summary(selected=1, no_op=1)
        assert await release_evidence(world, occurrence) is None
        # Only the current state was read: no build reached the Product.
        assert [rev for _, rev in ibs.diffs()] == [CURRENT]


# ---------------------------------------------------------------------------
# 3. Per-track-source transactions (Local mutation and concurrency)
# ---------------------------------------------------------------------------


class TestTrackSourceTransactions:
    async def test_track_sources_run_in_code_point_order_with_their_units(
        self, world: ReleaseWorld, ibs: ProductIBS, units: UnitSessions
    ) -> None:
        """Four track sources, each with one released occurrence: they are
        evaluated by codestream, then package, in code-point order
        (`Example-tools` < `example` < `example-libs`, SP6 < SP7); each
        track source's units open, commit, and close before the next track
        source's first IBS request, and no IBS request occurs inside a
        unit."""
        sources = [
            (OTHER_CODESTREAM, PACKAGE),
            (IBS_REFERENCE, SIBLING_PACKAGE),
            (IBS_REFERENCE, UPPERCASE_PACKAGE),
            (IBS_REFERENCE, PACKAGE),
        ]
        by_source: dict[tuple[str, str], Occurrence] = {}
        for n, (codestream, package) in enumerate(sources, start=1):
            (occurrence,) = await _seeded(
                world, package_name=package, reference=codestream
            )
            by_source[(codestream, package)] = occurrence
            cve = _cve(occurrence)
            ibs.track(
                package,
                [(rr(n, REPOSITORY, package=package, codestream=codestream), (cve,))],
                current=(cve,),
                codestream=codestream,
            )
        events: list[str] = []
        units.events = events
        ibs.events = events
        hook = Outcomes(events=events)

        result = await _reconcile(
            DownloadServer(), [o.candidate() for o in by_source.values()], hook
        )

        assert result == summary(selected=4, updated=4)
        first_of_codestream = [
            "ibs:source",
            "ibs:diff",
            "ibs:history",
            "ibs:collection",
            "ibs:diff",
            "ibs:meta",
        ]
        later_of_codestream = ["ibs:diff", "ibs:history", "ibs:collection", "ibs:diff"]
        unit = ["unit", "commit", "hook:updated", "close"]
        assert events == [
            *first_of_codestream,
            *unit,
            *later_of_codestream,
            *unit,
            *later_of_codestream,
            *unit,
            *first_of_codestream,
            *unit,
        ]
        assert _ibs_requests_inside_units(events) == []
        order = [
            (IBS_REFERENCE, UPPERCASE_PACKAGE),
            (IBS_REFERENCE, PACKAGE),
            (IBS_REFERENCE, SIBLING_PACKAGE),
            (OTHER_CODESTREAM, PACKAGE),
        ]
        diff_paths = list(dict.fromkeys(path for path, _ in ibs.diffs()))
        assert diff_paths == [f"/source/{c}/{p}" for c, p in order]
        assert [by_source[key].id for key in order] == [
            outcome.occurrence_id for outcome in hook.received
        ]
        # One source-info request per codestream names its packages.
        assert [
            (s.path, [v for k, v in s.query if k == "package"])
            for s in ibs.of("source")
        ] == [
            (
                f"/source/{IBS_REFERENCE}",
                sorted([UPPERCASE_PACKAGE, PACKAGE, SIBLING_PACKAGE]),
            ),
            (f"/source/{OTHER_CODESTREAM}", [PACKAGE]),
        ]
        for n, key in enumerate(sources, start=1):
            occurrence = by_source[key]
            assert await released_events(world, occurrence.ticket_id) == [
                occurrence.track_released_event(accepted_z(n), REQUEST_BASE + n)
            ]

    async def test_later_track_source_failure_keeps_earlier_evidence(
        self, world: ReleaseWorld, ibs: ProductIBS
    ) -> None:
        (first,) = await _seeded(world)
        (second,) = await _seeded(world, reference=OTHER_CODESTREAM)
        _script_evidence(ibs, first, "track_release")
        ibs.fail_source(OTHER_CODESTREAM, status_response(403, MARKER.encode()))
        hook = Outcomes()

        with capture_logs() as logs:
            result = await _reconcile(
                DownloadServer(), [second.candidate(), first.candidate()], hook
            )

        assert result == summary(selected=2, updated=1, failed=1)
        assert hook.kinds == [(first.id, "updated"), (second.id, "failed")]
        assert _own(logs) == [
            track_source_failed(OTHER_CODESTREAM, PACKAGE, 1, "http_status"),
            occurrence_failed(second, None, "http_status"),
            run_completed(selected=2, updated=1, failed=1),
        ]
        assert MARKER not in repr(logs)
        assert await released_events(world, first.ticket_id) == [
            first.track_released_event(accepted_z(1), REQUEST_BASE + 1)
        ]
        assert await release_evidence(world, second) is None
        assert await events_of(world, second.ticket_id) == []

    async def test_soft_time_limit_in_a_later_track_source_keeps_earlier_evidence(
        self,
        world: ReleaseWorld,
        ibs: ProductIBS,
        units: UnitSessions,
        clients: IBSClients,
    ) -> None:
        """The second track source's first IBS request raises the signal: it
        propagates; the first track source's commit and outcome hook stay,
        and the client is closed."""
        (first,) = await _seeded(world)
        (second,) = await _seeded(world, reference=OTHER_CODESTREAM)
        _script_evidence(ibs, first, "track_release")
        signal = SoftTimeLimitExceeded()
        ibs.fail_source(OTHER_CODESTREAM, raising(signal))
        hook = Outcomes()

        with capture_logs() as logs, pytest.raises(SoftTimeLimitExceeded) as raised:
            await _reconcile(
                DownloadServer(), [first.candidate(), second.candidate()], hook
            )

        assert raised.value is signal
        assert hook.kinds == [(first.id, "updated")]
        assert len(units.sessions) == 1
        assert units.closed == units.sessions
        assert len(clients.created) == 1
        assert clients.closed == clients.created
        assert logged(logs, OCCURRENCE_FAILED) == []
        assert logged(logs, RUN_COMPLETED) == []
        assert await released_at(world, first) == accepted_at(1)
        assert await release_evidence(world, second) is None
        assert await events_of(world, second.ticket_id) == []


# ---------------------------------------------------------------------------
# 4. One IBSClient per invocation (Fetcher: Algorithm, step 4)
# ---------------------------------------------------------------------------


class TestIBSClientLifecycle:
    async def test_one_client_serves_every_track_source_and_is_closed(
        self, world: ReleaseWorld, ibs: ProductIBS, clients: IBSClients
    ) -> None:
        (released,) = await _seeded(world)
        (negative,) = await _seeded(world, package_name=SIBLING_PACKAGE)
        (other,) = await _seeded(world, reference=OTHER_CODESTREAM)
        _script_evidence(ibs, released, "track_release")
        ibs.source(OTHER_CODESTREAM, PACKAGE)

        result = await _reconcile(
            DownloadServer(),
            [released.candidate(), negative.candidate(), other.candidate()],
        )

        assert result == summary(selected=3, updated=1, no_op=2)
        assert len(clients.created) == 1
        assert clients.closed == clients.created
        assert {served.path for served in ibs.of("source")} == {
            f"/source/{IBS_REFERENCE}",
            f"/source/{OTHER_CODESTREAM}",
        }

    @pytest.mark.parametrize("ending", ["soft-time-limit", "commit-exception"])
    async def test_client_is_closed_when_the_invocation_raises(
        self,
        world: ReleaseWorld,
        ibs: ProductIBS,
        units: UnitSessions,
        clients: IBSClients,
        ending: str,
    ) -> None:
        (occurrence,) = await _seeded(world)
        _script_evidence(ibs, occurrence, "track_release")
        error: BaseException
        if ending == "soft-time-limit":
            error = SoftTimeLimitExceeded()
            ibs.history_responder(IBS_REFERENCE, PACKAGE, raising(error))
        else:
            error = OperationalError("COMMIT", None, Exception("fictional reset"))
            units.failing_commit = (0, error)
        hook = Outcomes()

        with pytest.raises(type(error)) as raised:
            await _reconcile(DownloadServer(), [occurrence.candidate()], hook)

        assert raised.value is error
        assert hook.received == []
        assert len(clients.created) == 1
        assert clients.closed == clients.created
        assert await release_evidence(world, occurrence) is None
        assert await events_of(world, occurrence.ticket_id) == []

    @pytest.mark.parametrize("case", ["all-matched", "all-failed", "empty"])
    async def test_no_client_when_no_occurrence_reaches_the_ibs_stage(
        self, world: ReleaseWorld, ibs: ProductIBS, clients: IBSClients, case: str
    ) -> None:
        occurrences = [] if case == "empty" else await _seeded(world, 2)
        server = DownloadServer()
        if case == "all-matched":
            server.add(
                REPOSITORY, repository(matching(*(o.cve_id for o in occurrences)))
            )
        elif case == "all-failed":
            server.script(
                server.repomd_url(REPOSITORY),
                download_status(503),
            )

        result = await _reconcile(server, [o.candidate() for o in occurrences])

        expected = {
            "all-matched": summary(selected=2, updated=2),
            "all-failed": summary(selected=2, failed=2),
            "empty": summary(),
        }[case]
        assert result == expected
        assert clients.created == []
        assert ibs.server.requests == []


# ---------------------------------------------------------------------------
# 5. IBS failures and logs (IBS Evidence Outcomes; Error Handling)
# ---------------------------------------------------------------------------


class TestIBSFailures:
    async def test_one_event_per_reason_category_of_a_track_source(
        self, world: ReleaseWorld, ibs: ProductIBS
    ) -> None:
        """Two occurrences of one track source fail with different reasons:
        the last build of the first one has a malformed issue set; the only
        build of the second one carries its CVE, so its decision needs the
        GA evidence, whose codestream metadata answers HTTP 403. One
        `ibs_product_release_track_source_failed` per reason category, each
        counting its occurrence once, in category order."""
        first, second = await _seeded(world, 2, current=())
        first_cve, second_cve = _cve(first), _cve(second)
        checksums = ibs.track(
            PACKAGE,
            [
                (rr(1, REPOSITORY), (first_cve,)),
                (rr(2, OTHER_REPOSITORY), (second_cve,)),
            ],
            current=(first_cve, second_cve),
        )
        ibs.diff(IBS_REFERENCE, PACKAGE, checksums[0], xml_response(b"<<fictional"))
        ibs.meta_responder(IBS_REFERENCE, status_response(403))

        with capture_logs() as logs:
            result = await _reconcile(
                DownloadServer(),
                [
                    first.candidate(current=(REPOSITORY,)),
                    second.candidate(current=(OTHER_REPOSITORY,)),
                ],
            )

        assert result == summary(selected=2, failed=2)
        assert logged(logs, TRACK_SOURCE_FAILED) == [
            track_source_failed(IBS_REFERENCE, PACKAGE, 1, "http_status"),
            track_source_failed(IBS_REFERENCE, PACKAGE, 1, "malformed_xml"),
        ]
        assert logged(logs, OCCURRENCE_FAILED) == [
            occurrence_failed(first, None, "malformed_xml"),
            occurrence_failed(second, None, "http_status"),
        ]

    @pytest.mark.parametrize(
        ("responder", "reason"),
        [
            pytest.param(
                status_response(403, f"<status>{MARKER}</status>".encode()),
                "http_status",
                id="http-403",
            ),
            pytest.param(
                raising(
                    httpx.ConnectError(
                        f"https://jdoe:{MARKER}@api.ibs.example.test refused"
                    )
                ),
                "transport",
                id="transport",
            ),
            pytest.param(
                xml_response(f"<revisionlist>{MARKER}".encode()),
                "malformed_xml",
                id="malformed",
            ),
        ],
    )
    async def test_failure_fails_only_the_occurrences_that_need_the_result(
        self,
        world: ReleaseWorld,
        ibs: ProductIBS,
        responder: Responder,
        reason: str,
    ) -> None:
        """Track source `example`: the first occurrence's CVE is not in the
        current state (complete without evidence before the history is
        needed); the history fails the other two. Track source
        `example-libs` in the same run records its evidence."""
        absent, *needing = await _seeded(world, 3)
        (other,) = await _seeded(world, package_name=SIBLING_PACKAGE)
        ibs.issues(IBS_REFERENCE, PACKAGE, CURRENT, *(_cve(o) for o in needing))
        ibs.history_responder(IBS_REFERENCE, PACKAGE, responder)
        _script_evidence(ibs, other, "track_release")
        hook = Outcomes()

        with capture_logs() as logs:
            result = await _reconcile(
                DownloadServer(),
                [o.candidate() for o in (absent, *needing, other)],
                hook,
            )

        assert result == summary(selected=4, updated=1, no_op=1, failed=2)
        assert sorted(hook.kinds) == sorted(
            [
                (absent.id, "no_op"),
                *((o.id, "failed") for o in needing),
                (other.id, "updated"),
            ]
        )
        assert _own(logs) == [
            track_source_failed(IBS_REFERENCE, PACKAGE, 2, reason),
            *(occurrence_failed(o, None, reason) for o in needing),
            run_completed(selected=4, updated=1, no_op=1, failed=2),
        ]
        rendered = repr(logs)
        for forbidden in (MARKER, "https://", "example.test", "<"):
            assert forbidden not in rendered
        for occurrence in (absent, *needing):
            assert await release_evidence(world, occurrence) is None
            assert await events_of(world, occurrence.ticket_id) == []
        assert await released_at(world, other) == accepted_at(1)

    @pytest.mark.parametrize(
        ("codestream", "package", "reason"),
        [
            pytest.param(
                "openSUSE:Leap:15.6:Update",
                PACKAGE,
                "outside_suse_namespace",
                id="outside-namespace",
            ),
            pytest.param(
                "openSUSE Leap 15.6",
                PACKAGE,
                "invalid_identity",
                id="invalid-codestream",
            ),
            pytest.param(
                "SUSE:SLE 15 SP6:Update",
                PACKAGE,
                "invalid_identity",
                id="invalid-suse-codestream",
            ),
            pytest.param(
                IBS_REFERENCE, "example libs", "invalid_identity", id="invalid-package"
            ),
        ],
    )
    async def test_track_source_failing_before_any_ibs_request(
        self,
        world: ReleaseWorld,
        ibs: ProductIBS,
        codestream: str,
        package: str,
        reason: str,
    ) -> None:
        """Track Source, step 1: both occurrences of the track source fail
        without a request about it (`codestream` is logged only for a
        `SUSE:` project); the valid track source of the run is evaluated."""
        failing = await _seeded(world, 2, package_name=package, reference=codestream)
        (valid,) = await _seeded(world)
        hook = Outcomes()

        with capture_logs() as logs:
            result = await _reconcile(
                DownloadServer(), [o.candidate() for o in (*failing, valid)], hook
            )

        assert result == summary(selected=3, no_op=1, failed=2)
        assert sorted(hook.kinds) == sorted(
            [*((o.id, "failed") for o in failing), (valid.id, "no_op")]
        )
        # The valid track source logs nothing, wherever it sorts.
        assert _own(logs) == [
            track_source_failed(codestream, package, 2, reason),
            *(occurrence_failed(o, None, reason) for o in failing),
            run_completed(selected=3, no_op=1, failed=2),
        ]
        assert ("codestream" in logged(logs, TRACK_SOURCE_FAILED)[0]) is (
            codestream == IBS_REFERENCE
        )
        # Only the valid track source is requested, and the source-info
        # request of its codestream does not name the invalid package.
        assert [
            (s.path, [v for k, v in s.query if k == "package"])
            for s in ibs.of("source")
        ] == [(f"/source/{IBS_REFERENCE}", [PACKAGE])]
        assert [path for path, _ in ibs.diffs()] == [
            f"/source/{IBS_REFERENCE}/{PACKAGE}"
        ]

    async def test_missing_credentials_fail_every_ibs_occurrence_without_request(
        self,
        world: ReleaseWorld,
        ibs: ProductIBS,
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        """No IBS credentials: every occurrence that reaches the IBS stage
        fails with `ibs_credentials` and no request reaches the IBS API,
        while the advisory match of the same run commits."""
        unconfigured = install_product_ibs(monkeypatch, configured=False)
        (matched,) = await _seeded(world)
        first, second = await _seeded(world, 2, current=(OTHER_REPOSITORY,))
        (other,) = await _seeded(
            world, reference=OTHER_CODESTREAM, current=(OTHER_REPOSITORY,)
        )
        server = DownloadServer()
        server.add(REPOSITORY, repository(matching(matched.cve_id)))

        with capture_logs() as logs:
            result = await _reconcile(
                server,
                [
                    matched.candidate(),
                    *(
                        o.candidate(current=(OTHER_REPOSITORY,))
                        for o in (first, second, other)
                    ),
                ],
            )

        assert result == summary(selected=4, updated=1, failed=3)
        assert unconfigured.server.requests == []
        assert ibs.server.requests == []
        assert _own(logs) == [
            track_source_failed(IBS_REFERENCE, PACKAGE, 2, "ibs_credentials"),
            occurrence_failed(first, None, "ibs_credentials"),
            occurrence_failed(second, None, "ibs_credentials"),
            track_source_failed(OTHER_CODESTREAM, PACKAGE, 1, "ibs_credentials"),
            occurrence_failed(other, None, "ibs_credentials"),
            run_completed(selected=4, updated=1, failed=3),
        ]
        assert await released_at(world, matched) == ISSUED_AT
        for failed in (first, second, other):
            assert await release_evidence(world, failed) is None


# ---------------------------------------------------------------------------
# 6. Races (Local mutation and concurrency)
# ---------------------------------------------------------------------------


def _winner(
    world: ReleaseWorld, occurrence: Occurrence
) -> Callable[[], Awaitable[None]]:
    """A concurrent invocation's committed advisory release of
    `occurrence`, through the package service (with its one event)."""

    async def commit() -> None:
        session = await world.open_session()
        await package_service.record_product_release(
            session,
            ticket_id=occurrence.ticket_id,
            package_id=occurrence.package_id,
            track_id=occurrence.track_id,
            ticket_package_product_id=occurrence.id,
            evidence=ProductReleaseEvidence.ADVISORY,
            released_at=WINNER_AT,
            advisory_id=OTHER_ADVISORY_ID,
        )
        await session.commit()

    return commit


class TestRaces:
    @pytest.mark.parametrize("kind", EVIDENCE_KINDS)
    async def test_release_committed_after_the_ibs_io_is_a_silent_no_op(
        self,
        world: ReleaseWorld,
        ibs: ProductIBS,
        units: UnitSessions,
        monkeypatch: pytest.MonkeyPatch,
        kind: str,
    ) -> None:
        (occurrence,) = await _seeded(world)
        _script_evidence(ibs, occurrence, kind)
        after_ibs_io(monkeypatch, _winner(world, occurrence))
        hook = Outcomes()

        with capture_logs() as logs:
            result = await _reconcile(DownloadServer(), [occurrence.candidate()], hook)

        assert result == summary(selected=1, no_op=1)
        assert hook.kinds == [(occurrence.id, "no_op")]
        assert len(units.sessions) == 1
        assert _own(logs) == [run_completed(selected=1, no_op=1)]
        assert await release_evidence(world, occurrence) == "advisory"
        assert await released_at(world, occurrence) == WINNER_AT
        assert await events_of(world, occurrence.ticket_id) == [
            occurrence.released_event(WINNER_Z, OTHER_ADVISORY_ID)
        ]

    async def test_unit_waits_for_the_ticket_lock_and_keeps_the_winner(
        self, world: ReleaseWorld, ibs: ProductIBS, units: UnitSessions
    ) -> None:
        """A holder locks the Ticket and records a release; after all IBS
        I/O, the IBS-evidence unit's first statement is the Ticket lock,
        proven waiting on the holder; after the holder's commit it observes
        the winner as a no-op."""
        (occurrence,) = await _seeded(world)
        _script_evidence(ibs, occurrence, "track_release")
        waiter = await world.open_session()
        units.queued.append(waiter)
        holder = await world.open_session()
        await package_service.record_product_release(
            holder,
            ticket_id=occurrence.ticket_id,
            package_id=occurrence.package_id,
            track_id=occurrence.track_id,
            ticket_package_product_id=occurrence.id,
            evidence=ProductReleaseEvidence.ADVISORY,
            released_at=WINNER_AT,
            advisory_id=OTHER_ADVISORY_ID,
        )
        hook = Outcomes()

        async with DownloadServer().client() as client:
            with SessionStatementRecorder(waiter) as recorder:
                task = world.start(
                    waiter,
                    reconcile_ibs_product_releases(
                        [occurrence.candidate()],
                        client=client,
                        fetcher_name=FETCHER,
                        on_outcome=hook,
                    ),
                )
                await assert_lock_wait(task, waiter=waiter, blocked_by=holder)
                served = len(ibs.served)
                assert served > 0
                assert len(recorder.statements) == 1
                assert TICKET_LOCK.search(recorder.statements[0])
                await holder.commit()
                result = await asyncio.wait_for(task, timeout=WAIT)

        assert result == summary(selected=1, no_op=1)
        assert hook.kinds == [(occurrence.id, "no_op")]
        assert len(ibs.served) == served
        assert recorder.writes() == []
        assert units.sessions == [waiter]
        assert await released_at(world, occurrence) == WINNER_AT
        assert await events_of(world, occurrence.ticket_id) == [
            occurrence.released_event(WINNER_Z, OTHER_ADVISORY_ID)
        ]

    @pytest.mark.parametrize("kind", EVIDENCE_KINDS)
    @pytest.mark.parametrize(
        "status", [TicketStatus.IGNORED, TicketStatus.DUPLICATED], ids=str
    )
    async def test_ticket_leaving_the_operable_states_after_the_ibs_io_is_stale(
        self,
        world: ReleaseWorld,
        ibs: ProductIBS,
        monkeypatch: pytest.MonkeyPatch,
        status: TicketStatus,
        kind: str,
    ) -> None:
        (occurrence,) = await _seeded(world)
        _script_evidence(ibs, occurrence, kind)
        seed = Seed(world.session, world)
        canonical = await seed.ticket(with_cve=False)
        await seed.commit()
        values: dict[str, Any] = {
            "status": status.value,
            "ignore_reason": ignore_reason_for(status),
        }
        if status is TicketStatus.DUPLICATED:
            values["duplicate_of_id"] = canonical.id
        after_ibs_io(
            monkeypatch,
            lambda: _commit(
                world,
                update(Ticket)
                .where(Ticket.id == occurrence.ticket_id)
                .values(**values),
            ),
        )
        hook = Outcomes()

        with capture_logs() as logs:
            result = await _reconcile(DownloadServer(), [occurrence.candidate()], hook)

        assert result == summary(selected=1, no_op=1)
        assert hook.kinds == [(occurrence.id, "no_op")]
        assert _own(logs) == [
            occurrence_stale(occurrence, "ticket_not_operable"),
            run_completed(selected=1, no_op=1),
        ]
        assert await release_evidence(world, occurrence) is None
        assert await events_of(world, occurrence.ticket_id) == []

    @pytest.mark.parametrize("kind", EVIDENCE_KINDS)
    async def test_track_reference_changed_after_selection_is_stale(
        self,
        world: ReleaseWorld,
        ibs: ProductIBS,
        monkeypatch: pytest.MonkeyPatch,
        kind: str,
    ) -> None:
        (occurrence,) = await _seeded(world)
        _script_evidence(ibs, occurrence, kind)
        after_ibs_io(
            monkeypatch,
            lambda: _commit(
                world,
                update(TicketPackageTrack)
                .where(TicketPackageTrack.id == occurrence.track_id)
                .values(reference=OTHER_CODESTREAM),
            ),
        )
        hook = Outcomes()

        with capture_logs() as logs:
            result = await _reconcile(DownloadServer(), [occurrence.candidate()], hook)

        assert result == summary(selected=1, no_op=1)
        assert hook.kinds == [(occurrence.id, "no_op")]
        assert _own(logs) == [
            occurrence_stale(occurrence, "scope_changed"),
            run_completed(selected=1, no_op=1),
        ]
        assert await release_evidence(world, occurrence) is None
        assert await events_of(world, occurrence.ticket_id) == []

    async def test_database_error_in_an_ibs_unit_fails_only_its_occurrence(
        self,
        world: ReleaseWorld,
        ibs: ProductIBS,
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        """Two occurrences of one track source with `track_release`
        evidence: the second's service call flushed, then a
        `SQLAlchemyError`; its unit rolls back and fails with a `null`
        repository and `database`; the first commits."""
        first, second = await _seeded(world, 2)
        cves = (_cve(first), _cve(second))
        ibs.track(PACKAGE, [(rr(1, REPOSITORY), cves)], current=cves)
        original = package_service.record_product_release

        async def failing(db: AsyncSession, **kwargs: Any) -> Any:
            result = await original(db, **kwargs)
            if kwargs["ticket_package_product_id"] == second.id:
                raise OperationalError("UPDATE", None, Exception(MARKER))
            return result

        monkeypatch.setattr(package_service, "record_product_release", failing)
        hook = Outcomes()

        with capture_logs() as logs:
            result = await _reconcile(
                DownloadServer(), [first.candidate(), second.candidate()], hook
            )

        assert result == summary(selected=2, updated=1, failed=1)
        assert hook.kinds == [(first.id, "updated"), (second.id, "failed")]
        assert _own(logs) == [
            occurrence_failed(second, None, "database"),
            run_completed(selected=2, updated=1, failed=1),
        ]
        assert MARKER not in repr(logs)
        assert await released_events(world, first.ticket_id) == [
            first.track_released_event(accepted_z(1), REQUEST_BASE + 1)
        ]
        assert await release_evidence(world, second) is None
        assert await events_of(world, second.ticket_id) == []


# ---------------------------------------------------------------------------
# 7. No cross-run state (Reuse and Cost)
# ---------------------------------------------------------------------------


class TestNoCrossRunState:
    async def test_each_invocation_requests_the_ibs_evidence_again(
        self, world: ReleaseWorld, ibs: ProductIBS, clients: IBSClients
    ) -> None:
        (occurrence,) = await _seeded(world)

        first = await _reconcile(DownloadServer(), [occurrence.candidate()])
        after_first = list(ibs.served)
        second = await _reconcile(DownloadServer(), [occurrence.candidate()])

        assert first == second == summary(selected=1, no_op=1)
        assert [s.kind for s in after_first] == ["source", "diff"]
        assert ibs.served == after_first * 2
        assert len(clients.created) == 2
        assert clients.closed == clients.created


# ---------------------------------------------------------------------------
# 8. Request delay across both stages (Fetcher: Request Delay)
# ---------------------------------------------------------------------------


class TestRequestDelay:
    async def test_one_spacing_state_spans_both_stages_without_a_wait_in_a_unit(
        self,
        world: ReleaseWorld,
        ibs: ProductIBS,
        units: UnitSessions,
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        """An advisory match, a `track_release` occurrence, and one without
        evidence: every request but the first waits the delay, including the
        first IBS request after the advisory units, and no wait or request
        happens while a unit is open."""
        (matched,) = await _seeded(world)
        (track,) = await _seeded(world, current=(OTHER_REPOSITORY,))
        (negative,) = await _seeded(
            world, package_name=SIBLING_PACKAGE, current=(OTHER_REPOSITORY,)
        )
        cve = _cve(track)
        ibs.track(PACKAGE, [(rr(1, OTHER_REPOSITORY), (cve,))], current=(cve,))
        server = DownloadServer()
        server.add(REPOSITORY, repository(matching(matched.cve_id)))
        events: list[str] = []
        delays: list[float] = []
        units.events = events
        ibs.events = events

        async def sleep(delay: float) -> None:
            delays.append(delay)
            events.append("sleep")

        async def closed() -> None:
            events.append("advisory-io-done")

        monkeypatch.setattr(
            ibs_product_download,
            "asyncio",
            SimpleNamespace(Lock=asyncio.Lock, sleep=sleep),
        )
        between_phases(monkeypatch, closed)

        async with recording_client(server, events) as client:
            result = await reconcile_ibs_product_releases(
                [
                    matched.candidate(),
                    track.candidate(current=(OTHER_REPOSITORY,)),
                    negative.candidate(current=(OTHER_REPOSITORY,)),
                ],
                client=client,
                fetcher_name=FETCHER,
                request_delay=0.25,
            )

        assert result == summary(selected=3, updated=2, no_op=1)
        boundary = events.index("advisory-io-done")
        advisory_io = events[:boundary]
        # Four requests examine REPOSITORY, one finds OTHER_REPOSITORY absent.
        assert advisory_io == ["http", *["sleep", "http"] * 4]
        assert events[boundary + 1 :] == [
            *["unit", "commit", "close"],
            "sleep",
            "ibs:source",
            "sleep",
            "ibs:diff",
            "sleep",
            "ibs:history",
            "sleep",
            "ibs:collection",
            "sleep",
            "ibs:diff",
            "sleep",
            "ibs:meta",
            *["unit", "commit", "close"],
            "sleep",
            "ibs:diff",
        ]
        assert delays == [0.25] * events.count("sleep")
        assert _ibs_requests_inside_units(events) == []


# ---------------------------------------------------------------------------
# 9. Live-chain contract (External Contract Verification Status)
# ---------------------------------------------------------------------------


def _issue_set(name: str) -> tuple[str, str]:
    """The `(path, rev)` of the recorded request of issue-set fixture
    `name`."""
    return (
        live.product_release_record(name)["path"],
        dict(live.product_release_query(name))["rev"],
    )


def _history_issue_set(revision: int) -> tuple[str, str]:
    [name] = [n for n, r in live.HISTORY_DIFF_FIXTURES.items() if r == revision]
    return _issue_set(name)


class TestLiveChain:
    async def test_live_documents_establish_track_release_and_ga_evidence(
        self, world: ReleaseWorld, ibs: ProductIBS
    ) -> None:
        """The sanitized live chain of `curl` in `SUSE:SLE-15-SP4:Update`,
        one track source of one invocation, for two Tickets whose Products
        have only the LTSS repository (absent from the download server):
        CVE-2025-11563 is released by the first request of the latest
        unbroken run of LTSS builds that carry it (revision 23); `GA_CVE`,
        carried by every LTSS build and by the locked GA project's own
        `curl`, by the GA project. Each issue set is read at most once."""
        seed = Seed(world.session, world)
        track_ticket = await seed.ticket(cve_id=live.CVE)
        ga_ticket = await seed.ticket(cve_id=live.GA_CVE)
        released = await seed.occurrence(
            track_ticket,
            await seed.product(current=(live.LTSS_REPOSITORY,)),
            package_name=live.PACKAGE,
            reference=live.CODESTREAM,
        )
        ga = await seed.occurrence(
            ga_ticket,
            await seed.product(current=(live.LTSS_REPOSITORY,)),
            package_name=live.PACKAGE,
            reference=live.CODESTREAM,
        )
        await seed.commit()
        served = live.serve_product_release_chain(ibs.server)
        server = DownloadServer()
        probe = await world.probe()
        candidates = [
            c
            for c in await load_product_release_candidates(probe)
            if c.occurrence_id in {released.id, ga.id}
        ]
        await probe.rollback()

        with capture_logs() as logs:
            result = await _reconcile(server, candidates)

        assert result == summary(selected=2, updated=2)
        assert _own(logs) == [run_completed(selected=2, updated=2)]
        assert [str(r.url) for r in server.requests] == [
            server.repomd_url(live.LTSS_REPOSITORY)
        ]
        assert await release_evidence(world, released) == "track_release"
        assert await released_at(world, released) == live.TRACK_RELEASE_ACCEPTED_AT
        assert await events_of(world, track_ticket.id) == [
            released.track_released_event(
                "2026-03-17T19:57:02Z", live.TRACK_RELEASE_REQUEST
            )
        ]
        assert await release_evidence(world, ga) == "codestream_ga"
        assert await released_at(world, ga) is None
        assert await events_of(world, ga_ticket.id) == [
            ga.ga_released_event(live.GA_PROJECT)
        ]
        current = _issue_set("diff_current")
        walk_cve = {_history_issue_set(r) for r in (27, 25, 24, 23, 20)}
        walk_ga = {_history_issue_set(r) for r in live.LTSS_REVISIONS}
        assert served.count(current) == 1
        assert len(served) == len(set(served))
        assert set(served) == {current, *walk_cve, *walk_ga, _issue_set("diff_ga")}


# ---------------------------------------------------------------------------
# 10. Product GA Evidence (Pool Repositories; Pool Builds)
# ---------------------------------------------------------------------------

POOL: Final = "SUSE:Products:SLE-Example:15-SP6:x86_64"
FAILING_POOL: Final = "SUSE:Products:SLE-Example:15-SP6:aarch64"


@dataclass
class Repositories(DownloadServer):
    """The anonymous download front door: update repositories as
    `DownloadServer` serves them, pool repositories (`/SUSE/Products/`)
    from `pools`. When `events` is set, appends `"update"` or `"pool"` per
    request."""

    pools: PoolServer = field(default_factory=PoolServer)
    events: list[str] | None = None

    def __call__(self, request: httpx.Request) -> httpx.Response:
        pool = request.url.path.startswith("/ibs/SUSE/Products/")
        if self.events is not None:
            self.events.append("pool" if pool else "update")
        if pool:
            return self.pools(request)
        return super().__call__(request)


def srpm(n: int) -> str:
    """The fictional source RPM file name of the build of release `n`."""
    return f"{PACKAGE}-1.{n}-150600.3.{n}.1.src.rpm"


def shipping(*source_rpms: str) -> Artifact:
    """A gzip pool primary artifact whose binaries come from `source_rpms`."""
    return pool_artifact(
        primary_document(
            *(
                binary_entry(f"{PACKAGE}-bin{i}", name)
                for i, name in enumerate(source_rpms)
            )
        )
    )


def repository_failed(
    pool: str, count: int, reason_category: str, http_status: int | None
) -> dict[str, Any]:
    entry: dict[str, Any] = {
        "event": REPOSITORY_FAILED,
        "log_level": "warning",
        "repository": pool,
        "affected_occurrence_count": count,
        "reason_category": reason_category,
    }
    if http_status is not None:
        entry["http_status"] = http_status
    return entry


async def _candidates(
    world: ReleaseWorld, *occurrences: Occurrence
) -> list[ProductReleaseCandidate]:
    """The selected candidates of `occurrences`, as the fetcher loads them."""
    probe = await world.probe()
    wanted = {occurrence.id for occurrence in occurrences}
    candidates = [
        c
        for c in await load_product_release_candidates(probe)
        if c.occurrence_id in wanted
    ]
    await probe.rollback()
    assert len(candidates) == len(wanted)
    return candidates


class TestProductGAEvidence:
    async def test_product_ga_records_the_release_request_without_time(
        self, world: ReleaseWorld, ibs: ProductIBS, units: UnitSessions
    ) -> None:
        """The Product's pool ships the build of release 1, which no
        release delivered to its repositories: `product_ga`, `released_at`
        NULL, and exactly one `product_released` event with the release
        request number."""
        (occurrence,) = await _seeded(world, current=(OTHER_REPOSITORY, POOL))
        cve = _cve(occurrence)
        first = rr(1, UNREACHED_REPOSITORY)
        ibs.track(PACKAGE, [(first, (cve,))], current=(cve,))
        ibs.build_results(IBS_REFERENCE, {first.release_package: [srpm(1)]})
        server = Repositories()
        server.pools.add(POOL, shipping(srpm(1)))
        hook = Outcomes()

        with capture_logs() as logs:
            result = await _reconcile(
                server, await _candidates(world, occurrence), hook
            )

        assert result == summary(selected=1, updated=1)
        assert hook.kinds == [(occurrence.id, "updated")]
        assert await release_evidence(world, occurrence) == "product_ga"
        assert await released_at(world, occurrence) is None
        assert await events_of(world, occurrence.ticket_id) == [
            occurrence.product_ga_released_event(first.number)
        ]
        assert len(units.sessions) == 1
        assert _own(logs) == [run_completed(selected=1, updated=1)]
        # The advisory stage requested only the update repository.
        assert [str(r.url) for r in server.requests] == [
            server.repomd_url(OTHER_REPOSITORY)
        ]

    async def test_mixed_track_source(
        self, world: ReleaseWorld, ibs: ProductIBS
    ) -> None:
        """One track source, three Products: one whose pool ships the
        build of release 1, which reached none of its repositories
        (`product_ga`); two without a pool that received release 2, one of
        whose Ticket CVE the locked GA project contains (`codestream_ga`)
        and one whose it does not (`track_release`). One build-result
        request and one pool examination serve the track source."""
        (pool_ga,) = await _seeded(world, current=(OTHER_REPOSITORY, POOL))
        (track,) = await _seeded(world)
        (ga,) = await _seeded(world)
        cves = tuple(_cve(o) for o in (pool_ga, track, ga))
        first = rr(1, UNREACHED_REPOSITORY)
        second = rr(2, REPOSITORY)
        ibs.track(PACKAGE, [(first, cves), (second, cves)], current=cves)
        ibs.ga(PACKAGE, _cve(ga))
        ibs.build_results(
            IBS_REFERENCE,
            {first.release_package: [srpm(1)], second.release_package: [srpm(2)]},
        )
        server = Repositories()
        server.pools.add(POOL, shipping(srpm(1)))

        result = await _reconcile(server, await _candidates(world, pool_ga, track, ga))

        assert result == summary(selected=3, updated=3)
        assert await release_evidence(world, pool_ga) == "product_ga"
        assert await released_events(world, pool_ga.ticket_id) == [
            pool_ga.product_ga_released_event(first.number)
        ]
        assert await release_evidence(world, track) == "track_release"
        assert await released_at(world, track) == accepted_at(2)
        assert await released_events(world, track.ticket_id) == [
            track.track_released_event(accepted_z(2), second.number)
        ]
        assert await release_evidence(world, ga) == "codestream_ga"
        assert await released_events(world, ga.ticket_id) == [
            ga.ga_released_event(GA_PROJECT)
        ]
        assert ibs.builds() == [[first.release_package, second.release_package]]
        assert len(server.pools.requests_to(server.pools.repomd_url(POOL))) == 2

    @pytest.mark.parametrize(
        ("responder", "reason", "http_status"),
        [
            pytest.param(download_status(403), "http_status", 403, id="http-403"),
            pytest.param(
                lambda _: download_xml(b"<<fictional"),
                "xml_structure",
                None,
                id="malformed-repomd",
            ),
        ],
    )
    async def test_failed_pool_is_logged_once_at_repository_level(
        self,
        world: ReleaseWorld,
        ibs: ProductIBS,
        responder: Callable[[httpx.Request], httpx.Response],
        reason: str,
        http_status: int | None,
    ) -> None:
        """Three Products share a failing pool: two occurrences of the
        track source `example` and one of the later track source
        `example-libs` need it. The pool is examined once; one
        `ibs_product_release_repository_failed` after the first track
        source counts its two occurrences; every failed occurrence names
        the pool, also in the later track source; no track-source-level
        event. The occurrence of a Product without that pool records its
        release."""
        first, second = await _seeded(
            world, 2, current=(OTHER_REPOSITORY, FAILING_POOL)
        )
        (without,) = await _seeded(world)
        (later,) = await _seeded(
            world,
            package_name=SIBLING_PACKAGE,
            current=(OTHER_REPOSITORY, FAILING_POOL),
        )
        cves = tuple(_cve(o) for o in (first, second, without))
        delivered = rr(1, REPOSITORY)
        ibs.track(PACKAGE, [(delivered, cves)], current=cves)
        sibling_release = rr(2, UNREACHED_REPOSITORY, package=SIBLING_PACKAGE)
        ibs.track(
            SIBLING_PACKAGE, [(sibling_release, (_cve(later),))], current=(_cve(later),)
        )
        server = Repositories()
        server.pools.script(server.pools.repomd_url(FAILING_POOL), responder)
        hook = Outcomes()

        with capture_logs() as logs:
            result = await _reconcile(
                server,
                await _candidates(world, first, second, without, later),
                hook,
            )

        assert result == summary(selected=4, updated=1, failed=3)
        failing = sorted((first, second), key=lambda o: o.id)
        assert _own(logs) == [
            repository_failed(FAILING_POOL, 2, reason, http_status),
            *(occurrence_failed(o, FAILING_POOL, reason) for o in failing),
            occurrence_failed(later, FAILING_POOL, reason),
            run_completed(selected=4, updated=1, failed=3),
        ]
        assert logged(logs, TRACK_SOURCE_FAILED) == []
        assert len(server.pools.requests) == 1
        assert ibs.build_paths() == []
        assert await released_events(world, without.ticket_id) == [
            without.track_released_event(accepted_z(1), delivered.number)
        ]
        for occurrence in (first, second, later):
            assert await release_evidence(world, occurrence) is None
            assert await events_of(world, occurrence.ticket_id) == []

    async def test_pool_and_build_result_requests_are_spaced(
        self,
        world: ReleaseWorld,
        ibs: ProductIBS,
        units: UnitSessions,
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        """A Product with only a pool: the advisory stage requests nothing,
        so the first IBS request waits for nothing; every later IBS, pool
        (two `repomd.xml`, the primary artifact and its redirect), and
        build-result request waits the run's delay, and nothing waits or is
        requested while the unit is open."""
        (occurrence,) = await _seeded(world, current=(POOL,))
        cve = _cve(occurrence)
        first = rr(1, UNREACHED_REPOSITORY)
        ibs.track(PACKAGE, [(first, (cve,))], current=(cve,))
        ibs.build_results(IBS_REFERENCE, {first.release_package: [srpm(1)]})
        server = Repositories()
        server.pools.add(POOL, shipping(srpm(1)))
        events: list[str] = []
        delays: list[float] = []
        units.events = events
        ibs.events = events
        server.events = events

        async def sleep(delay: float) -> None:
            delays.append(delay)
            events.append("sleep")

        monkeypatch.setattr(
            ibs_product_download,
            "asyncio",
            SimpleNamespace(Lock=asyncio.Lock, sleep=sleep),
        )

        result = await _reconcile(
            server, [occurrence.candidate(current=(POOL,))], request_delay=0.25
        )

        assert result == summary(selected=1, updated=1)
        assert events == [
            "ibs:source",
            *["sleep", "ibs:diff"],
            *["sleep", "ibs:history"],
            *["sleep", "ibs:collection"],
            *["sleep", "pool"] * 4,
            *["sleep", "ibs:build"],
            *["sleep", "ibs:diff"],
            *["unit", "commit", "close"],
        ]
        assert delays == [0.25] * events.count("sleep")
        assert _ibs_requests_inside_units(events) == []
        assert await release_evidence(world, occurrence) == "product_ga"

    async def test_product_without_pool_examines_no_pool(
        self, world: ReleaseWorld, ibs: ProductIBS
    ) -> None:
        (occurrence,) = await _seeded(world)
        cve = _cve(occurrence)
        first = rr(1, REPOSITORY)
        ibs.track(PACKAGE, [(first, (cve,))], current=(cve,))
        ibs.build_results(IBS_REFERENCE, {first.release_package: [srpm(1)]})
        server = Repositories()
        server.pools.add(POOL, shipping(srpm(1)))

        result = await _reconcile(server, await _candidates(world, occurrence))

        assert result == summary(selected=1, updated=1)
        assert await release_evidence(world, occurrence) == "track_release"
        assert server.pools.requests == []
        assert ibs.build_paths() == []

    async def test_advisory_stage_never_requests_a_pool(
        self,
        world: ReleaseWorld,
        ibs: ProductIBS,
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        """The Product has an update repository and a pool: the advisory
        stage requests only the update repository; the pool is examined in
        the IBS stage, and the release that also delivered its build to the
        Product's repository records `track_release`."""
        (occurrence,) = await _seeded(world, current=(REPOSITORY, POOL))
        cve = _cve(occurrence)
        first = rr(1, REPOSITORY)
        ibs.track(PACKAGE, [(first, (cve,))], current=(cve,))
        ibs.build_results(IBS_REFERENCE, {first.release_package: [srpm(1)]})
        server = Repositories()
        server.pools.add(POOL, shipping(srpm(1)))
        events: list[str] = []
        server.events = events

        async def closed() -> None:
            events.append("advisory-io-done")

        between_phases(monkeypatch, closed)

        result = await _reconcile(server, await _candidates(world, occurrence))

        assert result == summary(selected=1, updated=1)
        boundary = events.index("advisory-io-done")
        assert events[:boundary] == ["update"]
        assert events[boundary + 1 :] == ["pool"] * 4
        assert await released_events(world, occurrence.ticket_id) == [
            occurrence.track_released_event(accepted_z(1), first.number)
        ]
